"""Декларативная база SQLAlchemy 2.0."""

from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Общий базовый класс всех ORM-моделей приложения."""
