"""Mail-бэкенды для доставки одноразовых кодов 3FA и сброса пароля.

Протокол ``MailBackend`` позволяет подменять доставку в тестах; в dev/демо
код пишется в лог (ConsoleMailBackend), в проде уходит SMTP (Mailpit из
docker-compose или smtp.mail.ru) через aiosmtplib (FR-A4, C.3).
"""

from __future__ import annotations

import logging
from typing import Protocol

import aiosmtplib
from email.message import EmailMessage

from app.core.config import Settings
from app.core.constants import OTP_PURPOSE_LOGIN

logger = logging.getLogger("app.mail")


class MailSendError(RuntimeError):
    """Не удалось доставить письмо с кодом."""


class MailBackend(Protocol):
    """Интерфейс доставки кода на e-mail."""

    async def send_otp(self, email: str, code: str, purpose: str) -> None:
        """Отправить одноразовый код ``code`` на ``email`` (purpose: login/recovery)."""
        ...


def _build_message(
    sender: str, ttl_seconds: int, email: str, code: str, purpose: str
) -> EmailMessage:
    """Собрать письмо: тема и тело зависят от назначения кода."""
    if purpose == OTP_PURPOSE_LOGIN:
        subject = "Код входа в Cryptography App"
        body = (
            f"Ваш код подтверждения входа: {code}\n"
            f"Код действён {ttl_seconds // 60} мин. "
            "Если вы не запрашивали вход — измените пароль."
        )
    else:
        subject = "Код восстановления пароля — Cryptography App"
        body = (
            f"Ваш код сброса пароля: {code}\n"
            f"Код действён {ttl_seconds // 60} мин. "
            "Никому не сообщайте этот код."
        )
    message = EmailMessage()
    message["From"] = sender or "noreply@cryptography.local"
    message["To"] = email
    message["Subject"] = subject
    message.set_content(body)
    return message


class ConsoleMailBackend:
    """Dev/test-бэкенд: код только в лог (уровень INFO), без сети."""

    async def send_otp(self, email: str, code: str, purpose: str) -> None:
        """Записать код в лог приложения."""
        logger.info("[console-mail] purpose=%s to=%s code=%s", purpose, email, code)


class SmtpMailBackend:
    """SMTP-бэкенд: aiosmtplib, SSL/STARTTLS по настройкам (Mailpit/smtp.mail.ru)."""

    def __init__(self, settings: Settings) -> None:
        """Сохранить параметры подключения и письма из конфигурации."""
        self._settings = settings
        self._host = settings.smtp_host
        self._port = settings.smtp_port
        self._security = settings.smtp_security
        self._login = settings.smtp_login
        self._password = settings.smtp_password.get_secret_value()
        self._timeout = settings.smtp_timeout_seconds
        self._from = settings.email_from

    async def send_otp(self, email: str, code: str, purpose: str) -> None:
        """Отправить письмо; сетевые сбои поднимают MailSendError (502 на роутере)."""
        message = _build_message(
            self._from, self._settings.otp_ttl_seconds, email, code, purpose
        )
        kwargs: dict[str, object] = {
            "hostname": self._host,
            "port": self._port,
            "timeout": self._timeout,
        }
        if self._security == "ssl":
            import ssl as _ssl

            kwargs["wrapper"] = _ssl  # aiosmtplib >= 2: implicit TLS через ssl-модуль
        elif self._security == "starttls":
            kwargs["start_tls"] = True
        if self._login:
            kwargs["username"] = self._login
            kwargs["password"] = self._password
        try:
            await aiosmtplib.send(message, **kwargs)
        except aiosmtplib.AIOSMTPException as exc:
            logger.error("SMTP-отправка не удалась (%s -> %s): %s", purpose, email, exc)
            raise MailSendError("Не удалось отправить письмо с кодом") from exc
        logger.info("Код %s отправлен на %s через SMTP", purpose, email)


def get_mail_backend(settings: Settings) -> MailBackend:
    """Фабрика бэкенда по MAIL_BACKEND: console (dev) или smtp (prod)."""
    if settings.mail_backend == "smtp":
        return SmtpMailBackend(settings)
    return ConsoleMailBackend()
