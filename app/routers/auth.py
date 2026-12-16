"""HTTP-слой аутентификации и 3FA (FR-A1…A6).

Только маршруты, DI и статус-коды; бизнес-логика — в AuthService.
Оркестрация 3FA: /login (пароль) → /otp/verify (e-mail) → /totp/verify либо
/recovery-code/verify (последний шаг выдаёт access+refresh).
"""

from __future__ import annotations

from fastapi import APIRouter, status

from app.core.deps import AuthServiceDep, CurrentUserDep
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    OTPRequest,
    PasswordResetRequest,
    PendingTokenResponse,
    RecoveryCodesResponse,
    RecoveryCodeVerifyRequest,
    RecoveryRequest,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    TOTPEnrollResponse,
    TOTPVerifyRequest,
    UserResponse,
)
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterRequest, svc: AuthServiceDep) -> UserResponse:
    """Регистрация: ранги guest/user/admin, regex-валидация, 10 recovery-кодов."""
    return await svc.register(body.login, body.email, body.password, body.rank)


@router.post("/login", response_model=PendingTokenResponse, status_code=status.HTTP_200_OK)
async def login(body: LoginRequest, svc: AuthServiceDep) -> PendingTokenResponse:
    """Шаг 1 из 3: пароль верный → pending-JWT + e-mail OTP отправлен."""
    return await svc.login(body.login, body.password)


@router.post(
    "/otp/verify",
    response_model=PendingTokenResponse,
    status_code=status.HTTP_200_OK,
)
async def verify_otp(body: OTPRequest, svc: AuthServiceDep) -> PendingTokenResponse:
    """Шаг 2 из 3: код из письма → обновлённый pending-JWT (amr +email).

    Финальные токены выдаёт /auth/totp/verify или /auth/recovery-code/verify:
    по оркестрации C.5 после e-mail остаётся ещё один фактор (FR-A3).
    """
    return await svc.verify_otp(body.pending_token, body.code)


@router.post("/totp/verify", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def verify_totp(body: TOTPVerifyRequest, svc: AuthServiceDep) -> TokenResponse:
    """Шаг 3 из 3: TOTP (окно ±1) → access + refresh."""
    return await svc.verify_totp(body.pending_token, body.totp_code)


@router.post(
    "/recovery-code/verify", response_model=TokenResponse, status_code=status.HTTP_200_OK
)
async def verify_recovery_factor(
    body: RecoveryCodeVerifyRequest, svc: AuthServiceDep
) -> TokenResponse:
    """Заменить недостающий TOTP-фактор одноразовым резервным кодом (FR-A6)."""
    return await svc.verify_recovery_factor(body.pending_token, body.code)


@router.post("/refresh", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def refresh(body: RefreshRequest, svc: AuthServiceDep) -> TokenResponse:
    """Продление сессии по refresh-токену (tv должна совпадать с БД)."""
    return await svc.refresh_access(body.refresh_token)


@router.post("/recovery/request", response_model=MessageResponse)
async def recovery_request(body: RecoveryRequest, svc: AuthServiceDep) -> MessageResponse:
    """Код сброса пароля на e-mail; ответ одинаков для любого логина (FR-A5)."""
    await svc.request_password_reset(body.login)
    return MessageResponse(message="код отправлен")


@router.post("/recovery/reset", response_model=MessageResponse)
async def recovery_reset(body: PasswordResetRequest, svc: AuthServiceDep) -> MessageResponse:
    """Сброс пароля по коду; все активные сессии инвалидируются."""
    await svc.reset_password(body.login, body.code, body.new_password)
    return MessageResponse(message="пароль изменён")


@router.post(
    "/recovery-codes",
    response_model=RecoveryCodesResponse,
    status_code=status.HTTP_201_CREATED,
)
async def recovery_codes(svc: AuthServiceDep, user: CurrentUserDep) -> RecoveryCodesResponse:
    """Выпустить новые 10 резервных кодов (показываются только один раз)."""
    codes = await svc.generate_recovery_codes(user.id)
    return RecoveryCodesResponse(codes=codes)


@router.get("/totp/enroll", response_model=TOTPEnrollResponse)
async def totp_enroll(svc: AuthServiceDep, user: CurrentUserDep) -> TOTPEnrollResponse:
    """Секрет и otpauth:// URI для настройки приложения-аутентификатора."""
    secret, uri = await svc.get_totp_enrollment(user.id)
    return TOTPEnrollResponse(totp_secret=secret, provisioning_uri=uri)


@router.get("/me", response_model=UserResponse)
async def me(user: CurrentUserDep) -> UserResponse:
    """Текущий пользователь по access-токену (проверка tv в deps.get_current_user)."""
    return AuthService.to_user_response(user)
