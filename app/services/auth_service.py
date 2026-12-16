"""Сервис аутентификации и 3FA (блок C плана): регистрация, логин, OTP/TOTP,
refresh, сброс пароля, резервные коды.

Порядок факторов (FR-A3): пароль → e-mail OTP → TOTP. Между шагами клиент
хранит short-lived pending-JWT (scope=pending_3fa) со списком пройденных
факторов в claim ``amr``. Все секреты в БД — только хэши Стрибога с солью
(FR-C6/C7, FR-A6); каждое значимое событие пишется в audit_log.
"""

from __future__ import annotations

import hmac
import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pyotp
from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.constants import (
    AUDIT_LOGIN_FAILED,
    AUDIT_LOGIN_PASSWORD_OK,
    AUDIT_LOGIN_SUCCESS,
    AUDIT_OTP_FAILED,
    AUDIT_OTP_SENT,
    AUDIT_PASSWORD_RESET,
    AUDIT_RECOVERY_CODE_USED,
    AUDIT_REGISTER,
    AUDIT_TOTP_FAILED,
    FACTOR_EMAIL,
    FACTOR_PASSWORD,
    FACTOR_TOTP,
    OTP_PURPOSE_LOGIN,
    OTP_PURPOSE_RECOVERY,
    OTP_RESEND_COOLDOWN_SECONDS,
    RANK_GUEST,
    SCOPE_PENDING,
    SCOPE_REFRESH,
    TOTP_VALID_WINDOW,
)
from app.core.security import (
    TokenError,
    create_access_token,
    create_pending_token,
    create_refresh_token,
    decode_token,
    generate_code_hash,
    hash_code,
)
from app.crypto.streebog_service import hash_password, new_salt, verify_password
from app.models.audit_log import AuditLog
from app.models.otp_code import OTPCode
from app.models.recovery_code import RecoveryCode
from app.models.user import User
from app.schemas.auth import (
    PendingTokenResponse,
    TokenResponse,
    UserResponse,
)
from app.services.mail_service import MailBackend

logger = logging.getLogger("app.auth")

# Алфавит резервных кодов без похожих символов (0/O, 1/I/L), ГОСТ-совместимость
# не требуется — это случайные токены, а не криптопараметры.
RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
RECOVERY_GROUP_SIZE = 4
RECOVERY_GROUPS = 3


class AuthService:
    """Бизнес-логика 3FA; session и mail внедряются из DI (routers/dependencies)."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        mail: MailBackend,
    ) -> None:
        """Сохранить сессию БД, настройки и mail-бэкенд."""
        self._session = session
        self._settings = settings
        self._mail = mail

    # ------------------------------------------------------------------ utils

    @staticmethod
    def _as_utc(value: datetime) -> datetime:
        """ORM-время из БД может быть naive (SQLite) — считаем его UTC."""
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value

    async def _audit(self, action: str, user_id: uuid.UUID | None, **details: Any) -> None:
        """Записать событие аудита (без commit — коммитит вызывающий метод)."""
        self._session.add(AuditLog(user_id=user_id, action=action, details=details))

    async def get_user_by_login(self, login: str) -> User | None:
        """Найти пользователя по логину."""
        result = await self._session.execute(select(User).where(User.login == login))
        return result.scalar_one_or_none()

    async def get_user_by_id(self, user_id: uuid.UUID) -> User | None:
        """Найти пользователя по id."""
        return await self._session.get(User, user_id)

    @staticmethod
    def to_user_response(user: User) -> UserResponse:
        """ORM → DTO: наружу не отдаём password_hash/salt/totp_secret."""
        return UserResponse(
            id=user.id,
            login=user.login,
            email=user.email,
            rank=user.rank,
            has_totp=user.totp_secret is not None,
            created_at=user.created_at,
        )

    def _issue_tokens(self, user: User) -> TokenResponse:
        """Выдать пару access/refresh текущей версии токенов пользователя."""
        return TokenResponse(
            access_token=create_access_token(
                user.id, user.rank, user.token_version, self._settings
            ),
            refresh_token=create_refresh_token(user.id, user.token_version, self._settings),
        )

    # -------------------------------------------------------------- register

    async def register(
        self, login: str, email: str, password: str, rank: str
    ) -> UserResponse:
        """Создать пользователя: PBKDF2-Streebog пароль, TOTP-секрет, 10 recovery-кодов.

        Гость (RANK_GUEST) — демо-роль без обязательной почты; для остальных
        уникальность login/email проверяется по БД до вставки (FR-A1, FR-A2).
        """
        if rank != RANK_GUEST:
            existing = await self._session.execute(
                select(User.login, User.email).where(
                    (User.login == login) | (User.email == email)
                )
            )
            row = existing.first()
            if row is not None:
                conflict = (
                    "Логин уже занят" if row.login == login else "E-mail уже зарегистрирован"
                )
                raise HTTPException(status.HTTP_409_CONFLICT, conflict)

        salt = new_salt(self._settings.password_salt_bytes)
        digest = hash_password(
            password, salt, self._settings.password_hash_iterations
        )
        user = User(
            login=login,
            email=email,
            password_hash=digest.hex(),
            salt=salt.hex(),
            rank=rank,
            totp_secret=pyotp.random_base32(),
            token_version=0,
        )
        self._session.add(user)
        await self._session.flush()  # нужен user.id для recovery-кодов и аудита

        codes = await self._create_recovery_codes(user.id)
        await self._audit(
            AUDIT_REGISTER, user.id, login=login, rank=rank, recovery_codes=len(codes)
        )
        await self._session.commit()
        logger.info("Зарегистрирован пользователь %s (rank=%s)", login, rank)
        await self._session.refresh(user)
        return self.to_user_response(user)

    # ----------------------------------------------------------------- login

    async def login(self, login: str, password: str) -> PendingTokenResponse:
        """Первый фактор: проверка пароля, затем выдача pending-JWT + e-mail OTP.

        Неверный пароль и неизвестный логин дают одинаковый 401 (нет oracle
        существования аккаунта); факт фиксируется в аудите (AUDIT_LOGIN_FAILED).
        """
        user = await self.get_user_by_login(login)
        ok = False
        if user is not None:
            ok = verify_password(
                password,
                bytes.fromhex(user.salt),
                self._settings.password_hash_iterations,
                bytes.fromhex(user.password_hash),
            )
        if user is None or not ok:
            await self._audit(
                AUDIT_LOGIN_FAILED, user.id if user else None, login=login
            )
            await self._session.commit()
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "Неверный логин или пароль"
            )

        await self._audit(AUDIT_LOGIN_PASSWORD_OK, user.id, login=login)
        pending = create_pending_token(user.id, [FACTOR_PASSWORD], self._settings)
        await self._send_email_otp(user, OTP_PURPOSE_LOGIN)
        await self._session.commit()
        return PendingTokenResponse(
            pending_token=pending,
            factors_completed=[FACTOR_PASSWORD],
            factors_required=[FACTOR_EMAIL, FACTOR_TOTP],
        )

    async def _send_email_otp(self, user: User, purpose: str) -> str:
        """Сгенерировать цифровой OTP, сохранить хэш (TTL) и отправить на почту.

        Повторная отправка чаще, чем раз в OTP_RESEND_COOLDOWN_SECONDS, — 429
        (rate-limit из C.3). Возвращает открытый код (только для тестов/логов).
        """
        latest = await self._session.execute(
            select(OTPCode)
            .where(OTPCode.user_id == user.id, OTPCode.purpose == purpose)
            .order_by(OTPCode.created_at.desc())
            .limit(1)
        )
        last = latest.scalar_one_or_none()
        now = datetime.now(UTC)
        if (
            last is not None
            and not last.used
            and last.created_at is not None
            and self._as_utc(last.created_at)
            > now - timedelta(seconds=OTP_RESEND_COOLDOWN_SECONDS)
        ):
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                f"Код уже отправлен, повтор через {OTP_RESEND_COOLDOWN_SECONDS} c",
            )

        upper = 10 ** self._settings.otp_length
        code = f"{secrets.randbelow(upper):0{self._settings.otp_length}d}"
        code_hash, salt_hex = generate_code_hash(code, self._settings.password_salt_bytes)
        self._session.add(
            OTPCode(
                user_id=user.id,
                purpose=purpose,
                code_hash=code_hash,
                salt=salt_hex,
                expires_at=now + timedelta(seconds=self._settings.otp_ttl_seconds),
            )
        )
        await self._mail.send_otp(user.email, code, purpose)
        await self._audit(AUDIT_OTP_SENT, user.id, purpose=purpose)
        return code

    async def _find_active_otp(self, user_id: uuid.UUID, purpose: str) -> OTPCode:
        """Вернуть последний неиспользованный непросроченный OTP или 400."""
        result = await self._session.execute(
            select(OTPCode)
            .where(
                OTPCode.user_id == user_id,
                OTPCode.purpose == purpose,
                OTPCode.used.is_(False),
            )
            .order_by(OTPCode.created_at.desc())
            .limit(1)
        )
        otp = result.scalar_one_or_none()
        if otp is None:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Нет активного кода, запросите новый"
            )
        if self._as_utc(otp.expires_at) < datetime.now(UTC):
            otp.used = True
            await self._audit(AUDIT_OTP_FAILED, user_id, reason="expired")
            await self._session.commit()
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Код истёк, запросите новый")
        return otp

    def _check_otp_code(self, otp: OTPCode, code: str) -> bool:
        """Сравнить хэш введённого кода с сохранённым (постоянное время)."""
        actual = hash_code(code, bytes.fromhex(otp.salt))
        return hmac.compare_digest(actual, bytes.fromhex(otp.code_hash))

    # ------------------------------------------------------------- 3FA step 2

    async def verify_otp(self, pending_token: str, code: str) -> PendingTokenResponse:
        """Второй фактор: e-mail OTP. Успех → обновлённый pending с amr+email."""
        payload = self._decode_pending(pending_token)
        user_id = uuid.UUID(payload["sub"])
        amr: list[str] = list(payload["amr"])
        # пользователь обязан существовать (мог быть удалён после выдачи pending)
        await self._require_user(user_id)

        otp = await self._find_active_otp(user_id, OTP_PURPOSE_LOGIN)
        if otp.attempts >= self._settings.otp_max_attempts:
            otp.used = True  # блокировка кода после превышения попыток
            await self._audit(AUDIT_OTP_FAILED, user_id, reason="max_attempts")
            await self._session.commit()
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Превышено число попыток, код заблокирован — запросите новый",
            )

        otp.attempts += 1
        if not self._check_otp_code(otp, code):
            if otp.attempts >= self._settings.otp_max_attempts:
                otp.used = True
            await self._audit(AUDIT_OTP_FAILED, user_id, attempts=otp.attempts)
            await self._session.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверный код из письма")

        otp.used = True
        if FACTOR_EMAIL not in amr:
            amr.append(FACTOR_EMAIL)
        pending = create_pending_token(user_id, amr, self._settings)
        await self._session.commit()
        required = [f for f in (FACTOR_EMAIL, FACTOR_TOTP) if f not in amr]
        return PendingTokenResponse(
            pending_token=pending,
            factors_completed=amr,
            factors_required=required,
        )

    # ------------------------------------------------------------- 3FA step 3

    async def verify_totp(self, pending_token: str, totp_code: str) -> TokenResponse:
        """Третий фактор: TOTP (pyotp, окно ±TOTP_VALID_WINDOW) → access+refresh."""
        payload = self._decode_pending(pending_token)
        user_id = uuid.UUID(payload["sub"])
        amr: list[str] = list(payload["amr"])
        user = await self._require_user(user_id)

        if user.totp_secret is None:
            await self._audit(AUDIT_TOTP_FAILED, user_id, reason="no_secret")
            await self._session.commit()
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "TOTP не настроен")

        validator = pyotp.TOTP(user.totp_secret)
        # окно ±TOTP_VALID_WINDOW шагов: pyotp принимает допуск в секундах
        if not validator.verify(
            totp_code, valid_window=TOTP_VALID_WINDOW * validator.interval
        ):
            await self._audit(AUDIT_TOTP_FAILED, user_id)
            await self._session.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверный TOTP-код")

        amr.append(FACTOR_TOTP)
        await self._audit(AUDIT_LOGIN_SUCCESS, user_id, amr=amr)
        await self._session.commit()
        return self._issue_tokens(user)

    async def verify_recovery_factor(self, pending_token: str, code: str) -> TokenResponse:
        """Резервный код вместо TOTP (FR-A6): второй фактор уже пройден (e-mail)."""
        payload = self._decode_pending(pending_token)
        user_id = uuid.UUID(payload["sub"])
        amr: list[str] = list(payload["amr"])
        if FACTOR_EMAIL not in amr:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Резервный код применяется после подтверждения e-mail",
            )
        user = await self._require_user(user_id)
        if not await self.use_recovery_code(user_id, code):
            await self._audit(AUDIT_TOTP_FAILED, user_id, reason="bad_recovery_code")
            await self._session.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверный или использованный код")
        amr.append(FACTOR_TOTP)
        await self._audit(AUDIT_LOGIN_SUCCESS, user_id, amr=amr, via="recovery_code")
        await self._session.commit()
        return self._issue_tokens(user)

    def _decode_pending(self, token: str) -> dict[str, Any]:
        """Раскодировать pending-JWT; неверный/просроченный → 401."""
        try:
            payload = decode_token(token, self._settings, expected_scope=SCOPE_PENDING)
        except TokenError as exc:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
        return payload

    async def _require_user(self, user_id: uuid.UUID) -> User:
        """Пользователь по id из токена; удалён после выпуска токена → 401."""
        user = await self.get_user_by_id(user_id)
        if user is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Пользователь не найден")
        return user

    # --------------------------------------------------------------- refresh

    async def refresh_access(self, refresh_token: str) -> TokenResponse:
        """Обмен refresh → новая пара токенов; tv должна совпадать с БД.

        Инкремент token_version (сброс пароля) делает все ранее выданные
        refresh-токены недействительными (FR-A5, инвалидация сессий).
        """
        try:
            payload = decode_token(refresh_token, self._settings, expected_scope=SCOPE_REFRESH)
        except TokenError as exc:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
        user = await self._require_user(uuid.UUID(payload["sub"]))
        if int(payload["tv"]) != user.token_version:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "Токен отозван (сессии сброшены)"
            )
        return self._issue_tokens(user)

    # ---------------------------------------------------------- TOTP enroll

    async def get_totp_enrollment(self, user_id: uuid.UUID) -> tuple[str, str]:
        """Вернуть (secret, otpauth:// URI) для добавления в аутентификатор."""
        user = await self._require_user(user_id)
        if user.totp_secret is None:
            user.totp_secret = pyotp.random_base32()
            await self._session.commit()
        uri = pyotp.TOTP(user.totp_secret).provisioning_uri(
            name=user.login, issuer_name=self._settings.totp_issuer
        )
        return user.totp_secret, uri

    # ------------------------------------------------------- recovery codes

    async def generate_recovery_codes(self, user_id: uuid.UUID) -> list[str]:
        """Выпустить N новых одноразовых кодов XXXX-XXXX-XXXX (FR-A6).

        Публичный метод: отзывает старые коды, выпускает новые и коммитит.
        """
        codes = await self._create_recovery_codes(user_id)
        await self._session.commit()
        return codes

    async def _create_recovery_codes(self, user_id: uuid.UUID) -> list[str]:
        """Выпустить N новых одноразовых кодов XXXX-XXXX-XXXX (FR-A6).

        Старые неиспользованные коды отзываются (used=True), чтобы набор
        всегда был актуальным. В БД — только хэш Стрибог-512 с отдельной
        солью на каждый код; открытые тексты возвращаются один раз.
        Commit выполняет вызывающий метод.
        """
        await self._session.execute(
            update(RecoveryCode)
            .where(RecoveryCode.user_id == user_id, RecoveryCode.used.is_(False))
            .values(used=True)
        )
        group_len = RECOVERY_GROUP_SIZE
        total_len = group_len * RECOVERY_GROUPS + (RECOVERY_GROUPS - 1)
        codes: list[str] = []
        for _ in range(self._settings.recovery_codes_count):
            raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(total_len))
            plain = "-".join(raw[i : i + group_len] for i in range(0, total_len, group_len + 1))
            code_hash, salt_hex = generate_code_hash(
                plain.upper(), self._settings.password_salt_bytes
            )
            self._session.add(
                RecoveryCode(user_id=user_id, code_hash=code_hash, salt=salt_hex)
            )
            codes.append(plain)
        await self._audit(
            AUDIT_REGISTER, user_id, event="recovery_codes_generated", count=len(codes)
        )
        return codes

    async def use_recovery_code(self, user_id: uuid.UUID, code: str) -> bool:
        """Потратить резервный код: сравнение хэшей, used=True, аудит.

        Формат нормализуется (регистр/пробелы), поэтому пользователь может
        ввести 'abcd-efgh-jkmn' вместо 'ABCD-EFGH-KMNP'.
        """
        normalized = code.strip().upper().replace(" ", "")
        if len(normalized) != RECOVERY_GROUP_SIZE * RECOVERY_GROUPS + RECOVERY_GROUPS - 1:
            return False
        result = await self._session.execute(
            select(RecoveryCode).where(
                RecoveryCode.user_id == user_id, RecoveryCode.used.is_(False)
            )
        )
        for record in result.scalars():
            actual = hash_code(normalized, bytes.fromhex(record.salt))
            if hmac.compare_digest(actual, bytes.fromhex(record.code_hash)):
                record.used = True
                await self._audit(AUDIT_RECOVERY_CODE_USED, user_id)
                return True
        return False

    # --------------------------------------------------------- password reset

    async def request_password_reset(self, login: str) -> None:
        """Отправить OTP purpose=recovery на почту пользователя (FR-A5).

        Для несуществующего логина — молчаливый no-op (тот же ответ, что и
        для существующего: нет oracle существования).
        """
        user = await self.get_user_by_login(login)
        if user is None:
            logger.info("Запрос сброса пароля для неизвестного логина: %s", login)
            await self._session.commit()
            return
        await self._send_email_otp(user, OTP_PURPOSE_RECOVERY)
        await self._session.commit()

    async def reset_password(self, login: str, code: str, new_password: str) -> None:
        """Сброс пароля по recovery-OTP: новый хэш, инкремент token_version.

        Инкремент версии инвалидирует ВСЕ выпущенные access/refresh токены
        (их claim ``tv`` перестаёт совпадать с БД).
        """
        user = await self.get_user_by_login(login)
        if user is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Пользователь не найден")
        otp = await self._find_active_otp(user.id, OTP_PURPOSE_RECOVERY)
        if otp.attempts >= self._settings.otp_max_attempts:
            otp.used = True
            await self._audit(AUDIT_OTP_FAILED, user.id, reason="max_attempts")
            await self._session.commit()
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS, "Код заблокирован, запросите новый"
            )
        otp.attempts += 1
        if not self._check_otp_code(otp, code):
            if otp.attempts >= self._settings.otp_max_attempts:
                otp.used = True
            await self._audit(AUDIT_OTP_FAILED, user.id, purpose=OTP_PURPOSE_RECOVERY)
            await self._session.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверный код сброса")

        otp.used = True
        salt = new_salt(self._settings.password_salt_bytes)
        digest = hash_password(new_password, salt, self._settings.password_hash_iterations)
        user.password_hash = digest.hex()
        user.salt = salt.hex()
        user.token_version += 1
        await self._audit(AUDIT_PASSWORD_RESET, user.id, login=login)
        await self._session.commit()
        logger.info("Пароль сброшен для %s, токен-версия %s", login, user.token_version)
