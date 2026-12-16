"""Движок SQLAlchemy 2.0 async, фабрика сессий и DI-зависимость get_db."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)


def build_engine(database_url: str, *, echo: bool = False) -> AsyncEngine:
    """Создать async-движок PostgreSQL (драйвер asyncpg)."""
    return create_async_engine(database_url, echo=echo, pool_pre_ping=True)


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Фабрика сессий: expire_on_commit=False, чтобы DTO читались после commit."""
    return async_sessionmaker(engine, expire_on_commit=False)


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """DI-зависимость: одна сессия на запрос, закрытие гарантировано.

    Фабрика берётся из app.state (создаётся в lifespan), поэтому тесты
    могут подменить её через dependency_overrides или состояние приложения.
    """
    factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with factory() as session:
        yield session


SessionDep = Annotated[AsyncSession, Depends(get_db)]
