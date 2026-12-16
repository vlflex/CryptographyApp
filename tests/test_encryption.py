"""Тесты сервиса шифрования: round-trip, история, RBAC, гостевой режим.

RSA-тест пропускается, пока Агент 1 не предоставит app/crypto/rsa_service.py;
для локальной проверки round-trip RSA в тестовой среде используется лёгкая
заглушка, удовлетворяющая протоколу RsaServiceProtocol (шифр — AES из
стандартной библиотеки cryptography только как замена перетасовке байтов).
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.crypto.errors import CryptoError, MacMismatchError
from app.models.audit_log import AuditLog
from app.models.user import User
from app.services.encryption_service import EncryptionService
from tests.conftest import make_user

MESSAGE = "Привет, ГОСТ! Secret 🔐"


async def _add_user(session: AsyncSession, rank: str = "user") -> User:
    user = make_user(session, rank)
    session.add(user)
    await session.commit()
    return user


async def test_kuznechik_roundtrip(session: AsyncSession, settings: Settings) -> None:
    """Кузнечик: шифрование → дешифрование возвращает исходный текст."""
    user = await _add_user(session)
    svc = EncryptionService(session, settings)
    record = await svc.encrypt_message(user.id, MESSAGE, "kuznechik")
    assert record.ciphertext != MESSAGE.encode()
    assert record.plaintext_hash and len(record.plaintext_hash) == 128
    assert record.iv is not None and record.mac is not None
    plaintext = await svc.decrypt_record(user, record.id)
    assert plaintext.decode("utf-8") == MESSAGE


async def test_kuznechik_unique_iv(session: AsyncSession, settings: Settings) -> None:
    """Один текст на одном ключе даёт разные шифртексты (уникальный IV)."""
    user = await _add_user(session)
    svc = EncryptionService(session, settings)
    r1 = await svc.encrypt_message(user.id, MESSAGE, "kuznechik")
    r2 = await svc.encrypt_message(user.id, MESSAGE, "kuznechik")
    assert r1.ciphertext != r2.ciphertext
    assert r1.iv != r2.iv
    assert r1.plaintext_hash == r2.plaintext_hash


async def test_mac_mismatch_detected(session: AsyncSession, settings: Settings) -> None:
    """Подмена шифртекста обнаруживается имитовставкой (Encrypt-then-MAC)."""
    user = await _add_user(session)
    svc = EncryptionService(session, settings)
    record = await svc.encrypt_message(user.id, MESSAGE, "kuznechik")
    record.ciphertext = bytes([record.ciphertext[0] ^ 0xFF]) + record.ciphertext[1:]
    with pytest.raises(MacMismatchError):
        await svc.decrypt_record(user, record.id)


async def test_audit_on_encrypt_decrypt(
    session: AsyncSession, settings: Settings
) -> None:
    """Шифрование и дешифрование пишут события в audit_log."""
    user = await _add_user(session)
    svc = EncryptionService(session, settings)
    record = await svc.encrypt_message(user.id, MESSAGE, "kuznechik")
    await svc.decrypt_record(user, record.id)
    logs = (await session.execute(select(AuditLog))).scalars().all()
    actions = {log.action for log in logs}
    assert {"encrypt", "decrypt"} <= actions


async def test_history_isolation(session: AsyncSession, settings: Settings) -> None:
    """Пользователь видит только свои записи (FR-U2)."""
    alice = await _add_user(session)
    bob = await _add_user(session)
    svc = EncryptionService(session, settings)
    ra = await svc.encrypt_message(alice.id, "alice secret", "kuznechik")
    await svc.encrypt_message(bob.id, "bob secret", "kuznechik")
    alice_records = await svc.get_user_records(alice.id)
    assert [r.id for r in alice_records] == [ra.id]
    # Чужую запись дешифровать нельзя.
    with pytest.raises(CryptoError):
        await svc.decrypt_record(bob, ra.id)


async def test_admin_sees_all(session: AsyncSession, settings: Settings) -> None:
    """Админ видит все записи (FR-AD1), обычный юзер — нет."""
    admin = await _add_user(session, rank="admin")
    user = await _add_user(session)
    svc = EncryptionService(session, settings)
    await svc.encrypt_message(admin.id, "admin msg", "kuznechik")
    rec = await svc.encrypt_message(user.id, "user msg", "kuznechik")
    all_records = await svc.get_admin_records(admin)
    assert {rec.id, *[r.id for r in all_records]} == {r.id for r in all_records}
    assert len(all_records) == 2
    # Админ может дешифровать чужую запись.
    assert (await svc.decrypt_record(admin, rec.id)).decode() == "user msg"
    plain_user = await _add_user(session)
    with pytest.raises(CryptoError):
        await svc.get_admin_records(plain_user)


async def test_guest_mode_no_db(session: AsyncSession, settings: Settings) -> None:
    """Гостевой режим: шифрование без сохранения в БД (FR-AD1)."""
    hexed = EncryptionService(session, settings).encrypt_guest(
        b"guest demo", "kuznechik"
    )
    assert bytes.fromhex(hexed)
    from app.models.record import Record

    assert (await session.execute(select(Record))).scalars().all() == []
    with pytest.raises(CryptoError):
        EncryptionService(session, settings).encrypt_guest(b"x" * 1001, "kuznechik")


# ---------------------------------------------------------------- RSA (Agent 1)


class _StubRsaService:
    """Заглушка протокола RsaServiceProtocol для теста интеграции RSA-пути."""

    def __init__(self, *args: object) -> None:
        self._store: dict[bytes, bytes] = {}

    def encrypt(self, data: bytes, key_id: str | None = None) -> bytes:
        token = uuid.uuid4().bytes
        self._store[token] = data
        return token + bytes(b ^ 0x5A for b in data)

    def decrypt(self, ciphertext: bytes, key_id: str | None = None) -> bytes:
        token, body = ciphertext[:16], ciphertext[16:]
        data = self._store[token]
        assert body == bytes(b ^ 0x5A for b in data)
        return data


async def test_rsa_roundtrip_with_stub(
    session: AsyncSession, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RSA round-trip через интерфейс Агент 1 (stub, если модуль ещё не готов)."""
    from app.services import encryption_service as es

    rsa_cls, _ = es.load_crypto_services()
    if rsa_cls is None:
        monkeypatch.setattr(es, "load_crypto_services", lambda: (_StubRsaService, None))
        svc_ctor = EncryptionService
    user = await _add_user(session)
    if rsa_cls is None:
        svc = svc_ctor(session, settings)
        # Пересоздаём с подменённой фабрикой.
        svc._rsa_cls = _StubRsaService  # noqa: SLF001
    else:
        svc = EncryptionService(session, settings)
    record = await svc.encrypt_message(user.id, MESSAGE, "rsa")
    assert record.algorithm == "rsa"
    assert record.iv is None and record.mac is None
    plaintext = await svc.decrypt_record(user, record.id)
    assert plaintext.decode("utf-8") == MESSAGE


async def test_file_limit(session: AsyncSession, settings: Settings) -> None:
    """Файл больше max_upload_size_mb отклоняется."""
    user = await _add_user(session)
    svc = EncryptionService(session, settings)
    big = b"x" * (settings.max_upload_size_mb * 1024 * 1024 + 1)
    with pytest.raises(CryptoError):
        await svc.encrypt_file(user.id, big, "big.bin", "kuznechik")
    record = await svc.encrypt_file(user.id, b"data", "note.txt", "kuznechik")
    assert record.original_name == "note.txt"
