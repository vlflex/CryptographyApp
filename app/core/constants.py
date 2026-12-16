"""Константы проекта: не секреты, поэтому живут в коде, а не в .env."""

from __future__ import annotations

import re
from pathlib import Path

DEFAULT_LOG_DIR: Path = Path("logs")

DEFAULT_MAINTENANCE_DATABASE = "postgres"
DB_ENCODING = "UTF8"
DB_TEMPLATE = "template0"
DB_LOCALE = "C"
DB_PROBE_TABLE = "_infra_probe"
SQL_CONNECT_TIMEOUT_SECONDS = 10.0
IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

SQLALCHEMY_ASYNCPG_SCHEME = "postgresql+asyncpg://"
ASYNCPG_SCHEME = "postgresql://"

SMTP_FALLBACK_PORT = 465
SMTP_FALLBACK_SECURITY = "ssl"
SMTP_FALLBACK_TIMEOUT_SECONDS = 20.0

# Роли (FR-A1): гость — демо без записи в БД, пользователь, админ.
RANK_GUEST = "guest"
RANK_USER = "user"
RANK_ADMIN = "admin"
RANKS: tuple[str, ...] = (RANK_GUEST, RANK_USER, RANK_ADMIN)

# Алгоритмы шифрования записей (FR-U1).
ALGORITHM_RSA = "rsa"
ALGORITHM_KUZNECHIK = "kuznechik"
ALGORITHMS: tuple[str, ...] = (ALGORITHM_RSA, ALGORITHM_KUZNECHIK)

# Назначения одноразовых кодов (FR-A4, FR-A5).
OTP_PURPOSE_LOGIN = "login"
OTP_PURPOSE_RECOVERY = "recovery"

# Действия аудита.
AUDIT_REGISTER = "register"
AUDIT_LOGIN_PASSWORD_OK = "login_password_ok"
AUDIT_LOGIN_FAILED = "login_failed"
AUDIT_LOGIN_SUCCESS = "login_success"
AUDIT_OTP_SENT = "otp_sent"
AUDIT_OTP_FAILED = "otp_failed"
AUDIT_TOTP_FAILED = "totp_failed"
AUDIT_PASSWORD_RESET = "password_reset"
AUDIT_RECOVERY_CODE_USED = "recovery_code_used"
AUDIT_ENCRYPT = "encrypt"
AUDIT_DECRYPT = "decrypt"
AUDIT_EXPORT = "export"

# JWT: области действия токенов в claim "scope".
SCOPE_ACCESS = "access"
SCOPE_REFRESH = "refresh"
SCOPE_PENDING = "pending_3fa"

# Этапы 3FA (claim "amr" pending-токена).
FACTOR_PASSWORD = "pwd"
FACTOR_EMAIL = "email"
FACTOR_TOTP = "totp"

# Кузнечик: длины по ГОСТ 34.12-2018 (n=128 бит, ключ 256 бит) и 34.13-2018.
KUZNECHIK_BLOCK_BYTES = 16
KUZNECHIK_KEY_BYTES = 32
KUZNECHIK_CTR_IV_BYTES = 8  # IV длины n/2, ГОСТ 34.13-2018 п. 5.3 (А.2.3)
KUZNECHIK_MAC_BYTES = 16  # имитовставка s = n = 128 бит, п. 5.6.1 (усечение не нужно)

# Стрибог-512: длина хэш-кода 64 байта (ГОСТ 34.11-2018).
STREEBOG512_BYTES = 64

# ЭЦП: рабочая кривая — 512 бит (Прил. А.3 ГОСТ 34.10-2018), подпись r||s LE.
SIGNATURE_BYTES = 128  # 2 * 64 (r и s по 512 бит)

# RSA: публичная экспонента и размер блока OAEP выводятся из модуля.
RSA_PUBLIC_EXPONENT = 65537

# OTP/TOTP.
OTP_RESEND_COOLDOWN_SECONDS = 60
TOTP_VALID_WINDOW = 1  # окно ±1 интервал (FR-A3, допуск рассинхронизации часов)

# Регулярные выражения валидации (FR-A2).
LOGIN_RE = re.compile(r"^[a-zA-Z0-9_]{3,50}$")
PASSWORD_RE = re.compile(r"^[A-Za-z0-9!@#$%^&*]{8,64}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
