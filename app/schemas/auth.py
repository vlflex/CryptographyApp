"""DTO аутентификации и 3FA (Pydantic v2): регистрация, логин, токены, коды.

Валидация regex — через ``field_validator`` по константам из
``app.core.constants`` (FR-A1, FR-A2): логины/пароли/почта проверяются
до обращения к БД.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.core.constants import (
    EMAIL_RE,
    LOGIN_RE,
    PASSWORD_RE,
    RANKS,
)


class RegisterRequest(BaseModel):
    """Запрос регистрации: логин, почта, пароль и ранг (guest/user/admin)."""

    login: str = Field(min_length=3, max_length=50, examples=["alice_01"])
    email: str = Field(max_length=255, examples=["alice@example.com"])
    password: str = Field(min_length=8, max_length=64, examples=["Sup3r#Pass"])
    rank: str = Field(default="user")

    @field_validator("login")
    @classmethod
    def _validate_login(cls, value: str) -> str:
        """Логин: ^[a-zA-Z0-9_]{3,50}$ (FR-A2)."""
        if not LOGIN_RE.fullmatch(value):
            raise ValueError("Логин: только буквы, цифры и '_', от 3 до 50 символов")
        return value

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        """E-mail по регулярному выражению из constants (FR-A2)."""
        if not EMAIL_RE.fullmatch(value):
            raise ValueError("Некорректный e-mail")
        return value.lower()

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        """Пароль: ^[A-Za-z0-9!@#$%^&*]{8,64}$ (FR-A2)."""
        if not PASSWORD_RE.fullmatch(value):
            raise ValueError(
                "Пароль: 8–64 символа, допустимы латиница, цифры и !@#$%^&*"
            )
        return value

    @field_validator("rank")
    @classmethod
    def _validate_rank(cls, value: str) -> str:
        """Ранг из трёх разрешённых (FR-A1)."""
        if value not in RANKS:
            raise ValueError(f"Ранг должен быть одним из {list(RANKS)}")
        return value


class LoginRequest(BaseModel):
    """Запрос логина: логин + пароль (первый фактор 3FA)."""

    login: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=64)


class TokenResponse(BaseModel):
    """Полная выдача после прохождения всех факторов 3FA."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class PendingTokenResponse(BaseModel):
    """Промежуточный ответ 3FA: pending-JWT + статус прохождения факторов."""

    pending_token: str = Field(description="JWT со scope=pending_3fa")
    factors_completed: list[str] = Field(default_factory=list)
    factors_required: list[str] = Field(default_factory=list)


class OTPRequest(BaseModel):
    """Проверка e-mail OTP: 6 цифр из письма (FR-A4)."""

    pending_token: str
    code: str = Field(min_length=6, max_length=6, examples=["123456"])

    @field_validator("code")
    @classmethod
    def _validate_digits(cls, value: str) -> str:
        """Код — ровно 6 цифр."""
        if not value.isdigit():
            raise ValueError("OTP-код должен состоять только из цифр")
        return value


class TOTPVerifyRequest(BaseModel):
    """Проверка TOTP-кода из приложения-аутентификатора (FR-A3)."""

    pending_token: str
    totp_code: str = Field(min_length=6, max_length=6, examples=["654321"])

    @field_validator("totp_code")
    @classmethod
    def _validate_digits(cls, value: str) -> str:
        """TOTP — ровно 6 цифр."""
        if not value.isdigit():
            raise ValueError("TOTP-код должен состоять только из цифр")
        return value


class RecoveryCodeVerifyRequest(BaseModel):
    """Проход второго фактора резервным кодом вместо TOTP (FR-A6)."""

    pending_token: str
    code: str = Field(min_length=14, max_length=14, examples=["ABCD-EFGH-KMNP"])


class RefreshRequest(BaseModel):
    """Обмен refresh-токена на новый access-токен."""

    refresh_token: str


class TOTPEnrollResponse(BaseModel):
    """Секрет TOTP и otpauth-URI для добавления в приложение-аутентификатор."""

    totp_secret: str
    provisioning_uri: str


class RecoveryCodesResponse(BaseModel):
    """Одноразовые коды восстановления; открытые тексты — только при создании."""

    codes: list[str]


class PasswordResetRequest(BaseModel):
    """Сброс пароля по коду восстановления с e-mail (FR-A5)."""

    login: str = Field(min_length=1, max_length=50)
    code: str = Field(min_length=6, max_length=6)
    new_password: str = Field(min_length=8, max_length=64)

    @field_validator("new_password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        """Новый пароль проходит ту же regex-валидацию, что и при регистрации."""
        if not PASSWORD_RE.fullmatch(value):
            raise ValueError(
                "Пароль: 8–64 символа, допустимы латиница, цифры и !@#$%^&*"
            )
        return value

    @field_validator("code")
    @classmethod
    def _validate_code(cls, value: str) -> str:
        """Код сброса — 6 цифр из письма."""
        if not value.isdigit():
            raise ValueError("Код сброса должен состоять только из цифр")
        return value


class RecoveryRequest(BaseModel):
    """Запрос кода сброса пароля на e-mail (FR-A5)."""

    login: str = Field(min_length=1, max_length=50)


class MessageResponse(BaseModel):
    """Универсальный ответ «операция выполнена»."""

    message: str


class UserResponse(BaseModel):
    """Публичный профиль пользователя (без хэшей, солей и секретов)."""

    id: uuid.UUID
    login: str
    email: str
    rank: str
    has_totp: bool
    created_at: datetime
