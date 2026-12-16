"""Бутстрап роли и БД PostgreSQL (идемпотентно, суперпользователь только здесь).

Запуск из корня проекта: python scripts/init_db.py [--update-password]
Скрипт подключается к служебной БД postgres под BOOTSTRAP_POSTGRES_* и
создаёт роль/БД приложения, затем проверяет вход целевой ролью.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import asyncpg  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.constants import (  # noqa: E402
    DB_ENCODING,
    DB_LOCALE,
    DB_TEMPLATE,
    DEFAULT_MAINTENANCE_DATABASE,
    IDENTIFIER_RE,
    SQL_CONNECT_TIMEOUT_SECONDS,
)
from app.core.logging_setup import setup_logging  # noqa: E402


def quote_identifier(name: str) -> str:
    """Безопасный идентификатор SQL: whitelist + двойные кавычки (DDL не параметризуется)."""
    if not IDENTIFIER_RE.match(name):
        raise ValueError(f"недопустимый идентификатор: {name!r}")
    return f'"{name}"'


def quote_literal(value: str) -> str:
    """Безопасный строковый литерал SQL: удвоение одинарных кавычек."""
    return "'" + value.replace("'", "''") + "'"


async def run(update_password: bool, log_file: Path) -> int:
    """Создать роль и БД, проверить вход. Возвращает код завершения 0/1."""
    logger = setup_logging(log_file, "init_db")
    settings = get_settings()
    role = settings.postgres_user
    database = settings.postgres_db
    password = settings.postgres_password.get_secret_value()

    try:
        conn = await asyncpg.connect(
            user=settings.bootstrap_postgres_user,
            password=settings.bootstrap_postgres_password.get_secret_value(),
            host=settings.bootstrap_postgres_host,
            port=settings.bootstrap_postgres_port,
            database=DEFAULT_MAINTENANCE_DATABASE,
            timeout=SQL_CONNECT_TIMEOUT_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Не удалось подключиться суперпользователем: %s", exc)
        return 1

    try:
        role_exists = await conn.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role)
        if role_exists:
            logger.info("Роль %s уже существует", role)
            if update_password:
                await conn.execute(
                    f"ALTER ROLE {quote_identifier(role)} "
                    f"WITH LOGIN PASSWORD {quote_literal(password)}"
                )
                logger.info("Пароль роли %s обновлён", role)
        else:
            await conn.execute(
                f"CREATE ROLE {quote_identifier(role)} "
                f"WITH LOGIN PASSWORD {quote_literal(password)}"
            )
            logger.info("Роль %s создана", role)

        db_exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", database)
        if db_exists:
            logger.info("БД %s уже существует", database)
        else:
            # CREATE DATABASE нельзя выполнять в транзакции; asyncpg — autocommit.
            await conn.execute(
                f"CREATE DATABASE {quote_identifier(database)} "
                f"OWNER {quote_identifier(role)} "
                f"ENCODING {quote_literal(DB_ENCODING)} "
                f"TEMPLATE {quote_identifier(DB_TEMPLATE)} "
                f"LC_COLLATE {quote_literal(DB_LOCALE)} "
                f"LC_CTYPE {quote_literal(DB_LOCALE)}"
            )
            logger.info("БД %s создана (owner=%s, UTF8, template0)", database, role)
    except Exception as exc:  # noqa: BLE001
        logger.error("Ошибка бутстрапа: %s", exc)
        return 1
    finally:
        await conn.close()

    try:
        check = await asyncpg.connect(
            user=role,
            password=password,
            host=settings.postgres_host,
            port=settings.postgres_port,
            database=database,
            timeout=SQL_CONNECT_TIMEOUT_SECONDS,
        )
        await check.close()
        logger.info("Вход под %s в БД %s: OK", role, database)
    except Exception as exc:  # noqa: BLE001
        logger.error("Вход целевой ролью не удался: %s", exc)
        return 1
    return 0


def main() -> None:
    """CLI-точка входа."""
    parser = argparse.ArgumentParser(description="Бутстрап роли и БД PostgreSQL")
    parser.add_argument("--update-password", action="store_true", help="обновить пароль роли")
    parser.add_argument("--log-file", type=Path, default=Path("logs/init_db.log"))
    args = parser.parse_args()
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    raise SystemExit(asyncio.run(run(args.update_password, args.log_file)))


if __name__ == "__main__":
    main()
