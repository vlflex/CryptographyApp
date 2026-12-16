"""Проверка инфраструктуры: PostgreSQL (проба DDL/DML) и SMTP (тестовое письмо).

Запуск: python scripts/check_infra.py [--skip-db] [--skip-smtp] [--to addr]
Код завершения 0 — всё зелёное, 1 — есть ошибки.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import aiosmtplib  # noqa: E402
import asyncpg  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.constants import DB_PROBE_TABLE, IDENTIFIER_RE, SQL_CONNECT_TIMEOUT_SECONDS  # noqa: E402
from app.core.db_utils import asyncpg_dsn  # noqa: E402
from app.core.logging_setup import setup_logging  # noqa: E402


async def check_db(log_file: Path) -> bool:
    """Подключиться целевой ролью, проверить кодировку и CREATE/INSERT/DROP."""
    logger = setup_logging(log_file, "check_infra")
    settings = get_settings()
    dsn = asyncpg_dsn(settings.database_url)
    try:
        conn = await asyncpg.connect(dsn, timeout=SQL_CONNECT_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001
        logger.error("PostgreSQL: подключение не удалось: %s", exc)
        return False
    try:
        version = await conn.fetchval("SELECT version()")
        encoding = await conn.fetchval("SHOW server_encoding")
        logger.info("PostgreSQL: %s", version)
        logger.info("Кодировка сервера: %s", encoding)
        if not IDENTIFIER_RE.match(DB_PROBE_TABLE):
            raise ValueError("недопустимое имя пробы")
        await conn.execute(f'CREATE TABLE "{DB_PROBE_TABLE}" (id integer)')
        await conn.execute(f'INSERT INTO "{DB_PROBE_TABLE}" VALUES (1)')
        value = await conn.fetchval(f'SELECT id FROM "{DB_PROBE_TABLE}"')
        await conn.execute(f'DROP TABLE "{DB_PROBE_TABLE}"')
        if value != 1:
            raise ValueError("проба SELECT вернула неожиданный результат")
        logger.info("Проба CREATE/INSERT/SELECT/DROP: OK")
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("PostgreSQL: проба не прошла: %s", exc)
        return False
    finally:
        await conn.close()


async def check_smtp(to_addr: str | None, log_file: Path) -> bool:
    """Отправить тестовое письмо через настроенный бэкенд."""
    logger = setup_logging(log_file, "check_infra")
    settings = get_settings()
    if settings.mail_backend == "console":
        logger.info("MAIL_BACKEND=console — SMTP не используется, проверка пропущена (OK)")
        return True
    recipient = to_addr or settings.email_from or settings.smtp_login
    message = EmailMessage()
    message["From"] = settings.email_from or settings.smtp_login
    message["To"] = recipient
    message["Subject"] = "Cryptography App: проверка SMTP"
    message.set_content("Тестовое письмо check_infra.py. Если вы его видите — SMTP работает.")
    try:
        await aiosmtplib.send(
            message,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            use_tls=settings.smtp_security == "ssl",
            start_tls=True if settings.smtp_security == "starttls" else None,
            username=settings.smtp_login,
            password=settings.smtp_password.get_secret_value(),
            timeout=settings.smtp_timeout_seconds,
        )
        logger.info("SMTP: письмо отправлено на %s через %s:%s",
                    recipient, settings.smtp_host, settings.smtp_port)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("SMTP: ошибка отправки: %s", exc)
        return False


async def run(skip_db: bool, skip_smtp: bool, to_addr: str | None, log_file: Path) -> int:
    """Выполнить выбранные проверки и вернуть итоговый код."""
    logger = setup_logging(log_file, "check_infra")
    db_ok = True if skip_db else await check_db(log_file)
    smtp_ok = True if skip_smtp else await check_smtp(to_addr, log_file)
    logger.info("Итог PostgreSQL: %s", "OK" if db_ok else "FAIL")
    logger.info("Итог SMTP: %s", "OK" if smtp_ok else "FAIL")
    return 0 if db_ok and smtp_ok else 1


def main() -> None:
    """CLI-точка входа."""
    parser = argparse.ArgumentParser(description="Проверка PostgreSQL и SMTP")
    parser.add_argument("--skip-db", action="store_true")
    parser.add_argument("--skip-smtp", action="store_true")
    parser.add_argument("--to", type=str, default=None, help="адрес получателя тестового письма")
    parser.add_argument("--log-file", type=Path, default=Path("logs/check_infra.log"))
    args = parser.parse_args()
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    raise SystemExit(asyncio.run(run(args.skip_db, args.skip_smtp, args.to, args.log_file)))


if __name__ == "__main__":
    main()
