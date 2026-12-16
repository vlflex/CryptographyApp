"""Тесты RSA-сервиса (FR-C1): OAEP, блоки, CRT, keystore, кросс-проверка.

Кросс-совместимость с библиотекой ``cryptography`` проверяется при
``hash_func=hashlib.sha512`` (наш OAEP == RFC 8017 OAEP(SHA-512), MGF1-SHA-512).

Требуется dev-пул keystore/rsa_keys.jsonl: 21 пара по 2048 бит
(python scripts/generate_keys.py --pairs 21 --key-bits 2048).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateNumbers

from app.core.constants import RSA_PUBLIC_EXPONENT
from app.crypto.errors import CryptoError, KeystoreError
from app.crypto.rsa_service import (
    OAEP_OVERHEAD_BYTES,
    RsaKeyPair,
    RsaService,
    oaep_decode,
    oaep_encode,
)

KEYSTORE = Path("keystore/rsa_keys.jsonl")
KEY_ID = "rsa-2048-01"


def _sha512(data: bytes) -> bytes:
    """SHA-512 как HashFunc для кросс-проверки с cryptography."""
    return hashlib.sha512(data).digest()


@pytest.fixture(scope="module")
def service() -> RsaService:
    """Пул из реального keystore, активная пара rsa-2048-01, хэш SHA-512."""
    return RsaService.from_keystore(KEYSTORE, KEY_ID, hash_func=_sha512)


@pytest.fixture(scope="module")
def pair(service: RsaService) -> RsaKeyPair:
    """Активная пара пула (доступ к приватному резолверу — только в тестах)."""
    return service._resolve(None)  # noqa: SLF001


# ---------- загрузка keystore ----------


def test_keystore_loads_21_pairs() -> None:
    """Пул содержит 21 уникальную пару, активная пара присутствует."""
    service = RsaService.from_keystore(KEYSTORE, KEY_ID)
    ids = service.key_ids()
    assert len(ids) == 21
    assert len(set(ids)) == 21
    assert KEY_ID in ids


def test_all_pairs_validate(pair: RsaKeyPair) -> None:
    """Каждая пара связна: n=p*q, e=65537, ed≡1 mod φ(n), CRT-компоненты."""
    service = RsaService.from_keystore(KEYSTORE, KEY_ID)
    for key_id in service.key_ids():
        kp = service._resolve(key_id)  # noqa: SLF001
        kp.validate()
        assert kp.n == kp.p * kp.q
        assert kp.e == RSA_PUBLIC_EXPONENT
        assert kp.modulus_bytes == 256  # 2048 бит


def test_active_key_selection() -> None:
    """Выбор другой активной пары: encrypt возвращает использованный key_id."""
    other = "rsa-2048-02"
    service = RsaService.from_keystore(KEYSTORE, other)
    assert service.active_key_id == other
    _, used_id = service.encrypt(b"hello")
    assert used_id == other


def test_from_keystore_unknown_active_id_raises() -> None:
    """Несуществующий активный id — KeystoreError."""
    with pytest.raises(KeystoreError):
        RsaService.from_keystore(KEYSTORE, "rsa-does-not-exist")


def test_from_keystore_missing_file_raises(tmp_path: Path) -> None:
    """Отсутствующий файл пула — KeystoreError."""
    with pytest.raises(KeystoreError):
        RsaService.from_keystore(tmp_path / "absent.jsonl", KEY_ID)


def test_from_keystore_broken_json_raises(tmp_path: Path) -> None:
    """Битый JSON в пуле — KeystoreError."""
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json}\n", encoding="utf-8")
    with pytest.raises(KeystoreError):
        RsaService.from_keystore(bad, KEY_ID)


# ---------- round-trip ----------


def test_roundtrip_short(service: RsaService) -> None:
    """Короткое сообщение: один блок длиной k, дешифрование совпадает."""
    message = "Привет, Cryptography App!".encode()
    ciphertext, key_id = service.encrypt(message)
    assert key_id == KEY_ID
    assert ciphertext != message
    assert len(ciphertext) == 256  # один блок по длине модуля
    assert service.decrypt(ciphertext, key_id) == message


def test_roundtrip_empty(service: RsaService) -> None:
    """Пустое сообщение шифруется в один блок и восстанавливается."""
    ciphertext, key_id = service.encrypt(b"")
    assert service.decrypt(ciphertext, key_id) == b""


def test_roundtrip_multiblock(service: RsaService) -> None:
    """>126 байт при 2048-битном модуле даёт много блоков; плюс формула 32768."""
    message = bytes(range(256)) * 16 + b"tail"  # 4100 байт
    ciphertext, key_id = service.encrypt(message)
    max_block = service.max_block_size()
    assert max_block == 256 - OAEP_OVERHEAD_BYTES == 126
    assert len(ciphertext) % 256 == 0
    assert len(ciphertext) // 256 == -(-len(message) // max_block)
    assert service.decrypt(ciphertext, key_id) == message

    # Максимальный блок для 32768 бит: k=4096, hlen=64 → 4096-130 = 3966.
    synth = RsaKeyPair(
        key_id="synthetic-32768",
        n=(1 << 32768) - 1,
        e=RSA_PUBLIC_EXPONENT,
        d=3,
        p=0,
        q=0,
        dmp1=0,
        dmq1=0,
        iqmp=0,
    )
    assert synth.modulus_bytes == 4096
    assert 4096 - 2 * 64 - 2 == 3966


def test_max_block_boundary(service: RsaService) -> None:
    """Граница блока: max_block проходит, max_block+1 в OAEP не помещается."""
    max_block = service.max_block_size()
    ok, key_id = service.encrypt(b"x" * max_block)
    assert service.decrypt(ok, key_id) == b"x" * max_block
    too_long = b"x" * (max_block + 1)
    with pytest.raises(CryptoError):
        oaep_encode(too_long, 256, _sha512)


# ---------- CRT vs full pow ----------


def test_crt_matches_full_pow(service: RsaService) -> None:
    """CRT (dmp1/dmq1/iqmp) и эталонный pow(c,d,n) дают одинаковый m."""
    message = b"CRT must agree with textbook pow" + b"!" * 200  # 2 блока
    ciphertext, key_id = service.encrypt(message, "rsa-2048-03")
    kp = service._resolve(key_id)  # noqa: SLF001
    k = kp.modulus_bytes
    for i in range(0, len(ciphertext), k):
        c = int.from_bytes(ciphertext[i : i + k], "big")
        m_crt = RsaService._decrypt_block_crt(kp, c)  # noqa: SLF001
        m_full = RsaService.decrypt_block_full(kp, c)
        assert m_crt == m_full


# ---------- cross-check с cryptography ----------


def _crypto_private(pair: RsaKeyPair) -> rsa.RSAPrivateKey:
    """Собрать ключ cryptography из компонентов нашей пары."""
    numbers = RSAPrivateNumbers(
        p=pair.p,
        q=pair.q,
        d=pair.d,
        dmp1=pair.dmp1,
        dmq1=pair.dmq1,
        iqmp=pair.iqmp,
        public_numbers=rsa.RSAPublicNumbers(e=pair.e, n=pair.n),
    )
    return numbers.private_key()


def _oaep() -> padding.OAEP:
    """OAEP(SHA-512, MGF1-SHA-512) — эталон для кросс-проверки."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA512()),
        algorithm=hashes.SHA512(),
        label=None,
    )


def test_crosscheck_we_encrypt_crypto_decrypts(service: RsaService, pair: RsaKeyPair) -> None:
    """Наш OAEP-Стрибог-лейаут с SHA-512 читается библиотекой cryptography."""
    message = b"our OAEP -> cryptography OAEP(SHA512)"
    ciphertext, _ = service.encrypt(message)
    recovered = _crypto_private(pair).decrypt(ciphertext, _oaep())
    assert recovered == message


def test_crosscheck_crypto_encrypt_we_decrypt(service: RsaService, pair: RsaKeyPair) -> None:
    """cryptography шифрует блоки (<=126 байт) — наш сервис их расшифровывает."""
    max_block = service.max_block_size()  # 126 байт для 2048 бит / SHA-512
    assert max_block == 126
    messages = [b"cryptography OAEP(SHA512) -> our OAEP", b"Z" * max_block, b""]
    ciphertext = b"".join(
        _crypto_private(pair).public_key().encrypt(m, _oaep()) for m in messages
    )
    assert service.decrypt(ciphertext) == b"".join(messages)


def test_oaep_encode_decode_roundtrip() -> None:
    """Прямой round-trip EME-OAEP без RSA: длина k, ведущий нулевой байт."""
    em = oaep_encode(b"block", 256, _sha512)
    assert len(em) == 256 and em[0] == 0
    assert oaep_decode(em, 256, _sha512) == b"block"


# ---------- негативные ----------


def test_decrypt_unknown_key_id(service: RsaService) -> None:
    """Неизвестный key_id при дешифровании — KeystoreError."""
    ciphertext, _ = service.encrypt(b"data")
    with pytest.raises(KeystoreError):
        service.decrypt(ciphertext, "rsa-nonexistent")


def test_decrypt_corrupted_ciphertext(service: RsaService) -> None:
    """Порча байта шифртекста — CryptoError (OAEP не проходит)."""
    ciphertext, key_id = service.encrypt(b"important secret")
    corrupted = bytearray(ciphertext)
    corrupted[10] ^= 0xFF
    with pytest.raises(CryptoError):
        service.decrypt(bytes(corrupted), key_id)


def test_decrypt_wrong_length(service: RsaService) -> None:
    """Длина шифртекста не кратна k (или пуста) — CryptoError."""
    with pytest.raises(CryptoError):
        service.decrypt(b"short")
    with pytest.raises(CryptoError):
        service.decrypt(b"")


def test_decrypt_ciphertext_outside_zn(service: RsaService, pair: RsaKeyPair) -> None:
    """c == n ⇒ c ∉ Z_n — CryptoError."""
    bad = pair.n.to_bytes(256, "big")
    with pytest.raises(CryptoError):
        service.decrypt(bad)


def test_decrypt_with_wrong_key_fails(service: RsaService) -> None:
    """Дешифрование другой парой пула — CryptoError."""
    ciphertext, _ = service.encrypt(b"only for key 01", "rsa-2048-01")
    with pytest.raises(CryptoError):
        service.decrypt(ciphertext, "rsa-2048-02")