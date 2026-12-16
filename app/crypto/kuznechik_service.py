"""Кузнечик (ГОСТ 34.12-2018) в режимах ГОСТ 34.13-2018: CTR + имитовставка.

Схема записи (FR-C3, FR-C4, FR-D1):
  * шифрование — режим гаммирования CTR (п. 5.3), IV длины n/2 = 8 байт,
    уникальный на каждую запись (требование п. 4.2);
  * целостность — имитовставка OMAC1/CMAC (п. 5.6, процедура дополнения 3)
    по схеме Encrypt-then-MAC: MAC(iv || ciphertext), s = n = 128 бит;
  * ключи шифрования и имитовставки РАЗДЕЛЬНЫЕ (примечание к п. 5.6.3).

Базовый шифр и режимы — библиотека gostcrypto, сверенная контрольными
примерами Прил. А ГОСТ 34.12-2018 и ГОСТ 34.13-2018 (см. tests).
"""

from __future__ import annotations

import hmac
import json
import secrets
from pathlib import Path

import gostcrypto.gostcipher as gostcipher

from app.core.constants import (
    KUZNECHIK_BLOCK_BYTES,
    KUZNECHIK_CTR_IV_BYTES,
    KUZNECHIK_KEY_BYTES,
    KUZNECHIK_MAC_BYTES,
)
from app.crypto.errors import KeystoreError, MacMismatchError


class KuznechikService:
    """Пара ключей (enc, mac) и операции encrypt/decrypt для одной записи."""

    def __init__(self, enc_key: bytes, mac_key: bytes) -> None:
        """Проверить длины и раздельность ключей (примеч. к п. 5.6.3)."""
        if len(enc_key) != KUZNECHIK_KEY_BYTES or len(mac_key) != KUZNECHIK_KEY_BYTES:
            raise KeystoreError("ключ Кузнечика должен быть 32 байта (256 бит)")
        if hmac.compare_digest(enc_key, mac_key):
            raise KeystoreError("ключи шифрования и имитовставки должны быть раздельными")
        self._enc_key = enc_key
        self._mac_key = mac_key

    @classmethod
    def from_pool(cls, pool_path: Path, key_id: str) -> KuznechikService:
        """Загрузить пару ключей из пула keystore/kuznechik_pool.json."""
        try:
            pool = json.loads(pool_path.read_text(encoding="utf-8"))
            enc_hex = pool["enc"][key_id]
            mac_hex = pool["mac"][key_id]
        except (OSError, KeyError, json.JSONDecodeError) as exc:
            raise KeystoreError(f"пул Кузнечика недоступен/повреждён: {exc}") from exc
        try:
            return cls(bytes.fromhex(enc_hex), bytes.fromhex(mac_hex))
        except ValueError as exc:
            raise KeystoreError(f"ключ {key_id}: не hex-строка") from exc

    @staticmethod
    def _pad_procedure_3(data: bytes) -> bytes:
        """Дополнение по процедуре 3 (ГОСТ 34.13-2018 п. 4.1.4).

        К незаполненному финальному блоку (len % n != 0, включая пустые
        данные) приписывается единица и нули до длины блока:
        ``data || 1 || 0*``. Полностью заполненный блок не дополняется —
        gostcrypto обрабатывает его корректно. Это обходит IndexError
        библиотеки на данных короче блока (len < 16 байт).
        """
        rem = len(data) % KUZNECHIK_BLOCK_BYTES
        if rem == 0:
            return data
        pad_len = KUZNECHIK_BLOCK_BYTES - rem
        return data + b"\x80" + b"\x00" * (pad_len - 1)

    def _mac(self, data: bytes) -> bytes:
        """Имитовставка OMAC1 (MODE_MAC), s = 128 бит, дополнение процедурой 3."""
        mac_cipher = gostcipher.new("kuznechik", bytearray(self._mac_key), gostcipher.MODE_MAC)
        mac_cipher.update(bytearray(self._pad_procedure_3(data)))
        return bytes(mac_cipher.digest(KUZNECHIK_MAC_BYTES))

    def encrypt(
        self, plaintext: bytes, iv: bytes | None = None
    ) -> tuple[bytes, bytes, bytes]:
        """Зашифровать: вернуть (ciphertext, iv, mac).

        IV генерируется CSPRNG на каждую запись; параметр iv нужен только
        для воспроизведения контрольных примеров ГОСТ в тестах.
        """
        if iv is None:
            iv = secrets.token_bytes(KUZNECHIK_CTR_IV_BYTES)
        if len(iv) != KUZNECHIK_CTR_IV_BYTES:
            raise ValueError("IV режима CTR должен быть 8 байт (n/2, ГОСТ 34.13 п. 5.3)")
        cipher = gostcipher.new(
            "kuznechik", bytearray(self._enc_key), gostcipher.MODE_CTR,
            init_vect=bytearray(iv),
        )
        ciphertext = bytes(cipher.encrypt(bytearray(plaintext)))
        mac = self._mac(iv + ciphertext)
        return ciphertext, iv, mac

    def decrypt(self, ciphertext: bytes, iv: bytes, mac: bytes) -> bytes:
        """Проверить имитовставку (Encrypt-then-MAC) и расшифровать CTR."""
        if len(iv) != KUZNECHIK_CTR_IV_BYTES:
            raise MacMismatchError("некорректная длина IV")
        expected = self._mac(iv + ciphertext)
        if not hmac.compare_digest(mac, expected):
            raise MacMismatchError("имитовставка не совпала: данные повреждены/подменены")
        cipher = gostcipher.new(
            "kuznechik", bytearray(self._enc_key), gostcipher.MODE_CTR,
            init_vect=bytearray(iv),
        )
        return bytes(cipher.decrypt(bytearray(ciphertext)))


def load_pool_active_id(pool_path: Path) -> str:
    """Прочитать активный key_id из пула (поле "active")."""
    try:
        pool = json.loads(pool_path.read_text(encoding="utf-8"))
        return str(pool["active"])
    except (OSError, KeyError, json.JSONDecodeError) as exc:
        raise KeystoreError(f"пул Кузнечика недоступен/повреждён: {exc}") from exc


__all__ = ["KuznechikService", "KUZNECHIK_BLOCK_BYTES", "load_pool_active_id"]
