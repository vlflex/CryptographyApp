"""Тесты Кузнечика по Прил. А ГОСТ 34.12-2018 и ГОСТ 34.13-2018 + сервис.

Контрольные векторы (официальный текст):
  * А.2.5 (34.12): блок 11223344... -> 7f679d90bebc24305a468d42b9d4edcd;
  * А.2.3 (34.13): CTR, IV = 1234567890abcef0, 4 блока;
  * А.2.7 (34.13): имитовставка s=64 -> 336f4d296059fbe3,
    полный блок (s=128) -> 336f4d296059fbe34ddeb35b37749c67.
"""

from __future__ import annotations

from pathlib import Path

import gostcrypto.gostcipher as gostcipher
import pytest

from app.crypto.errors import KeystoreError, MacMismatchError
from app.crypto.kuznechik_service import KuznechikService, load_pool_active_id

KEY_STD = bytes.fromhex(
    "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"
)
P_STD = bytes.fromhex("1122334455667700ffeeddccbbaa9988")
C_STD = bytes.fromhex("7f679d90bebc24305a468d42b9d4edcd")
P4_STD = bytes.fromhex(
    "1122334455667700ffeeddccbbaa9988"
    "00112233445566778899aabbcceeff0a"
    "112233445566778899aabbcceeff0a00"
    "2233445566778899aabbcceeff0a0011"
)
C4_CTR_STD = bytes.fromhex(
    "f195d8bec10ed1dbd57b5fa240bda1b8"
    "85eee733f6a13e5df33ce4b33c45dee4"
    "a5eae88be6356ed3d5e877f13564a3a5"
    "cb91fab1f20cbab6d1c6d15820bdba73"
)
IV_CTR_STD = bytes.fromhex("1234567890abcef0")
MAC64_STD = bytes.fromhex("336f4d296059fbe3")
MAC128_STD = bytes.fromhex("336f4d296059fbe34ddeb35b37749c67")

POOL_PATH = Path("keystore/kuznechik_pool.json")
MSG = "одно и то же сообщение".encode("utf-8")
DATA = "важные данные".encode("utf-8")


def _service() -> KuznechikService:
    """Сервис с ключом ГОСТ для enc и другим ключом для mac."""
    return KuznechikService(enc_key=KEY_STD, mac_key=KEY_STD[::-1])


def test_ecb_block_gost_3412_a25() -> None:
    ecb = gostcipher.new("kuznechik", bytearray(KEY_STD), gostcipher.MODE_ECB)
    assert bytes(ecb.encrypt(bytearray(P_STD)))[:16] == C_STD


def test_ctr_gost_3413_a23_via_service() -> None:
    ct, iv, mac = _service().encrypt(P4_STD, iv=IV_CTR_STD)
    assert ct == C4_CTR_STD
    assert iv == IV_CTR_STD
    assert len(mac) == 16


def test_mac_gost_3413_a27() -> None:
    mac_cipher = gostcipher.new(
        "kuznechik", bytearray(KEY_STD), gostcipher.MODE_MAC)
    mac_cipher.update(bytearray(P4_STD))
    assert bytes(mac_cipher.digest(8)) == MAC64_STD
    mac_cipher2 = gostcipher.new(
        "kuznechik", bytearray(KEY_STD), gostcipher.MODE_MAC)
    mac_cipher2.update(bytearray(P4_STD))
    assert bytes(mac_cipher2.digest(16)) == MAC128_STD


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 64, 1000])
def test_roundtrip_sizes(size: int) -> None:
    service = _service()
    plaintext = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
    ct, iv, mac = service.encrypt(plaintext)
    assert len(ct) == size
    assert service.decrypt(ct, iv, mac) == plaintext


def test_iv_unique_per_record() -> None:
    service = _service()
    _, iv1, _ = service.encrypt(MSG)
    _, iv2, _ = service.encrypt(MSG)
    assert iv1 != iv2 and len(iv1) == 8


def test_same_plaintext_different_ciphertext() -> None:
    """Демо: один текст, разные IV — разные шифртексты."""
    service = _service()
    ct1, _, _ = service.encrypt(MSG)
    ct2, _, _ = service.encrypt(MSG)
    assert ct1 != ct2


def test_tampered_ciphertext_rejected() -> None:
    service = _service()
    ct, iv, mac = service.encrypt(DATA)
    broken = bytearray(ct)
    broken[0] ^= 0x01
    with pytest.raises(MacMismatchError):
        service.decrypt(bytes(broken), iv, mac)


def test_tampered_mac_rejected() -> None:
    service = _service()
    ct, iv, mac = service.encrypt(DATA)
    broken_mac = bytearray(mac)
    broken_mac[-1] ^= 0x80
    with pytest.raises(MacMismatchError):
        service.decrypt(ct, iv, bytes(broken_mac))


def test_wrong_iv_rejected() -> None:
    service = _service()
    ct, iv, mac = service.encrypt(DATA)
    with pytest.raises(MacMismatchError):
        service.decrypt(ct, bytes(8), mac)


def test_keys_must_be_separate() -> None:
    with pytest.raises(KeystoreError):
        KuznechikService(enc_key=KEY_STD, mac_key=KEY_STD)


def test_key_length_validated() -> None:
    with pytest.raises(KeystoreError):
        KuznechikService(enc_key=b"short", mac_key=KEY_STD[::-1])


def test_from_pool_and_active() -> None:
    active = load_pool_active_id(POOL_PATH)
    service = KuznechikService.from_pool(POOL_PATH, active)
    ct, iv, mac = service.encrypt("проверка пула".encode("utf-8"))
    assert service.decrypt(ct, iv, mac) == "проверка пула".encode("utf-8")


def test_from_pool_missing_key() -> None:
    with pytest.raises(KeystoreError):
        KuznechikService.from_pool(POOL_PATH, "K99")
