"""Тесты Стрибога по контрольным примерам ГОСТ 34.11-2018 (Прил. А.2, А.3).

Векторы извлечены программно из официального текста (uploads/ГОСТы.docx).
В стандарте они записаны в обратном порядке байтов, поэтому сообщение и
хэш разворачиваются (проверено эмпирически: совпадение только при rev/rev).
"""

from __future__ import annotations

import hashlib
import hmac

import gostcrypto.gosthmac as gosthmac
import pytest

from app.crypto.streebog_service import (
    hash_password,
    hash_streebog256,
    hash_streebog512,
    new_salt,
    verify_password,
)

HMAC512 = "HMAC_GOSTR3411_2012_512"

# Прил. А.2.1: M1 (63 байта) — как напечатано в ГОСТ.
M1_STD = (
    "323130393837363534333231303938373635343332313039383736353433323130"
    "393837363534333231303938373635343332313039383736353433323130"
)
# Прил. А.3.1: M2 (63 байта).
M2_STD = (
    "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120"
    "fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5"
    "e220e5d1"
)
# Ожидаемые хэш-коды как напечатано в ГОСТ (А.2.2, А.2.3, А.3.2, А.3.3).
H512_M1_STD = (
    "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00f"
    "a1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b"
)
H256_M1_STD = "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d"
H512_M2_STD = (
    "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037"
    "613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e"
)
H256_M2_STD = "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d"


def _std_message(hex_std: str) -> bytes:
    """Сообщение в естественном порядке байтов (ГОСТ печатает наоборот)."""
    return bytes.fromhex(hex_std)[::-1]


def _std_digest(hex_std: str) -> bytes:
    """Хэш в естественном порядке байтов."""
    return bytes.fromhex(hex_std)[::-1]


def test_m1_streebog512() -> None:
    assert hash_streebog512(_std_message(M1_STD)) == _std_digest(H512_M1_STD)


def test_m1_streebog256() -> None:
    assert hash_streebog256(_std_message(M1_STD)) == _std_digest(H256_M1_STD)


def test_m2_streebog512() -> None:
    assert hash_streebog512(_std_message(M2_STD)) == _std_digest(H512_M2_STD)


def test_m2_streebog256() -> None:
    assert hash_streebog256(_std_message(M2_STD)) == _std_digest(H256_M2_STD)


def test_digest_lengths() -> None:
    assert len(hash_streebog512(b"abc")) == 64
    assert len(hash_streebog256(b"abc")) == 32


def _pbkdf2_reference(password: bytes, salt: bytes, iterations: int, dk_len: int) -> bytes:
    """Независимая реализация PBKDF2 (RFC 8017) поверх HMAC-Streebog512."""
    blocks = []
    counter = 1
    while sum(len(b) for b in blocks) < dk_len:
        u = bytes(
            gosthmac.new(HMAC512, bytearray(password),
                         data=bytearray(salt + counter.to_bytes(4, "big"))).digest()
        )
        result = bytearray(u)
        for _ in range(iterations - 1):
            u = bytes(gosthmac.new(HMAC512, bytearray(password),
                                   data=bytearray(u)).digest())
            result = bytearray(a ^ b for a, b in zip(result, u, strict=True))
        blocks.append(bytes(result))
        counter += 1
    return b"".join(blocks)[:dk_len]


def test_pbkdf2_matches_reference() -> None:
    salt = b"0123456789abcdef"
    expected = _pbkdf2_reference(b"password", salt, 100, 64)
    assert hash_password("password", salt, 100) == expected


def test_password_roundtrip_and_salt() -> None:
    salt1, salt2 = new_salt(32), new_salt(32)
    assert salt1 != salt2 and len(salt1) == 32
    h1 = hash_password("Str0ng!Pass", salt1, 1000)
    assert verify_password("Str0ng!Pass", salt1, 1000, h1)
    assert not verify_password("Str0ng!Pass", salt2, 1000, h1)
    assert not verify_password("wrong", salt1, 1000, h1)


def test_hmac_streebog_available() -> None:
    """HMAC-Streebog (Р 50.1.113-2016) доступен и детерминирован."""
    key = bytearray(b"k" * 32)
    d1 = bytes(gosthmac.new(HMAC512, key, data=bytearray(b"data")).digest())
    d2 = bytes(gosthmac.new(HMAC512, key, data=bytearray(b"data")).digest())
    assert d1 == d2 and len(d1) == 64
    assert hmac.compare_digest(d1, d2)


@pytest.mark.parametrize("data", [b"", b"a", b"x" * 64, b"y" * 1000])
def test_hash_deterministic(data: bytes) -> None:
    assert hash_streebog512(data) == hash_streebog512(data)
    assert hash_streebog512(data) != hashlib.sha512(data).digest()
