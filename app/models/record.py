"""Модель записи шифрования: в БД только шифртекст (FR-D1).

Поля iv/mac/key_id нужны для дешифрования; plaintext_hash — хэш Стрибог-512
исходного сообщения для PDF и контроля целостности (не открытый текст).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Record(Base):
    """Зашифрованное сообщение пользователя (FR-U1, FR-U2, FR-U3)."""

    __tablename__ = "records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    algorithm: Mapped[str] = mapped_column(String(16))
    key_id: Mapped[str] = mapped_column(String(64))
    iv: Mapped[str | None] = mapped_column(String(32), default=None)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    mac: Mapped[bytes | None] = mapped_column(LargeBinary, default=None)
    plaintext_hash: Mapped[str] = mapped_column(String(128))
    original_name: Mapped[str | None] = mapped_column(String(255), default=None)
    size_bytes: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
