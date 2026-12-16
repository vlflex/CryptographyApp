"""RSA-32768 (FR-C1, B.1.2): OAEP поверх Стрибог-512, CRT-расшифрование, блоки.

Схема (соответствует RFC 8017, PKCS#1 v2.2):
  * padding OAEP: hash = Стрибог-512 (ГОСТ 34.11-2018), MGF1 на том же хэше,
    label = None; параметр ``hash_func`` допускает подстановку hashlib-
    алгоритмов для кросс-проверки с библиотекой ``cryptography`` в тестах;
  * разбиение на блоки: max_block = k - 2*hlen - 2, где k = octets(n)
    (для 32768 бит и hlen=64 это 4096 - 130 = 3966 байт);
  * расшифрование ускорено по китайской теореме об остатках (dmp1, dmq1,
    iqmp из keystore); эталонный путь pow(c, d, n) оставлен для сверки;
  * пул пар загружается из JSONL (keystore/rsa_keys.jsonl), все числа —
    hex-строки без префикса 0x (формат scripts/generate_keys.py).

encrypt() возвращает (шифртекст, key_id) — ключ записи сохраняется в БД,
чтобы дешифровать позже той же парой из пула (FR-U1, FR-D1).
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal, getcontext
from pathlib import Path
from typing import Any

from app.core.constants import RSA_PUBLIC_EXPONENT, STREEBOG512_BYTES
from app.crypto.errors import CryptoError, KeystoreError
from app.crypto.streebog_service import hash_streebog512

HashFunc = Callable[[bytes], bytes]

OAEP_OVERHEAD_BYTES = 2 * STREEBOG512_BYTES + 2  # 2*hLen + 2 (RFC 8017, п. 7.1.1)


@dataclass(frozen=True)
class RsaKeyPair:
    """Пара ключей RSA из keystore; все компоненты — целые."""

    key_id: str
    n: int
    e: int
    d: int
    p: int
    q: int
    dmp1: int
    dmq1: int
    iqmp: int

    @property
    def modulus_bytes(self) -> int:
        """k — длина модуля в октетах (PKCS#1)."""
        return (self.n.bit_length() + 7) // 8

    @classmethod
    def from_json(cls, record: dict[str, Any]) -> RsaKeyPair:
        """Собрать пару из JSONL-записи генератора (hex-поля без 0x)."""
        try:
            pair = cls(
                key_id=str(record["id"]),
                n=int(str(record["n"]), 16),
                e=int(str(record["e"]), 16),
                d=int(str(record["d"]), 16),
                p=int(str(record["p"]), 16),
                q=int(str(record["q"]), 16),
                dmp1=int(str(record["dmp1"]), 16),
                dmq1=int(str(record["dmq1"]), 16),
                iqmp=int(str(record["iqmp"]), 16),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise KeystoreError(f"некорректная запись RSA-ключа: {exc}") from exc
        pair.validate()
        return pair

    def validate(self) -> None:
        """Проверить связность компонентов пары (n=pq, ed ≡ 1 mod φ(n))."""
        if self.n != self.p * self.q:
            raise KeystoreError(f"{self.key_id}: n != p*q")
        if self.e != RSA_PUBLIC_EXPONENT:
            raise KeystoreError(f"{self.key_id}: неожиданная экспонента e")
        phi = (self.p - 1) * (self.q - 1)
        if self.e * self.d % phi != 1:
            raise KeystoreError(f"{self.key_id}: e*d !≡ 1 (mod φ(n))")
        if self.dmp1 != self.d % (self.p - 1) or self.dmq1 != self.d % (self.q - 1):
            raise KeystoreError(f"{self.key_id}: неверные CRT-компоненты dmp1/dmq1")
        if self.iqmp * self.q % self.p != 1:
            raise KeystoreError(f"{self.key_id}: неверный iqmp")


def _mgf1(seed: bytes, length: int, hash_func: HashFunc) -> bytes:
    """MGF1 (RFC 8017, п. B.2.1): конкатенация H(seed || counter_be32)."""
    hlen = len(hash_func(b""))
    if length > 2**32 * hlen:
        raise CryptoError("MGF1: запрашиваемая длина превышает предел")
    out = bytearray()
    for counter in range(math.ceil(length / hlen)):
        out += hash_func(seed + counter.to_bytes(4, "big"))
    return bytes(out[:length])


def oaep_encode(message: bytes, k: int, hash_func: HashFunc, label: bytes = b"") -> bytes:
    """EME-OAEP-Encode (RFC 8017, п. 7.1.1), label пустой по умолчанию."""
    hlen = len(hash_func(b""))
    max_len = k - 2 * hlen - 2
    if len(message) > max_len:
        raise CryptoError(f"блок {len(message)} байт не помещается в OAEP (макс {max_len})")
    padded_label = hash_func(label)
    ps = b"\x00" * (k - len(message) - 2 * hlen - 2)
    db = padded_label + ps + b"\x01" + message
    seed = os.urandom(hlen)
    db_mask = _mgf1(seed, k - hlen - 1, hash_func)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask, strict=True))
    seed_mask = _mgf1(masked_db, hlen, hash_func)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask, strict=True))
    return b"\x00" + masked_seed + masked_db


def oaep_decode(encoded: bytes, k: int, hash_func: HashFunc, label: bytes = b"") -> bytes:
    """EME-OAEP-Decode (RFC 8017, п. 7.1.2); ошибки — единым сообщением."""
    hlen = len(hash_func(b""))
    if len(encoded) != k or k < 2 * hlen + 2:
        raise CryptoError("OAEP: некорректная длина блока (decryption error)")
    if encoded[0] != 0:
        raise CryptoError("OAEP: повреждённый блок (decryption error)")
    masked_seed, masked_db = encoded[1 : 1 + hlen], encoded[1 + hlen :]
    seed_mask = _mgf1(masked_db, hlen, hash_func)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask, strict=True))
    db_mask = _mgf1(seed, k - hlen - 1, hash_func)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask, strict=True))
    padded_label = db[:hlen]
    if padded_label != hash_func(label):
        raise CryptoError("OAEP: метка не совпала (decryption error)")
    one_index = db.find(b"\x01", hlen)
    if one_index < 0 or any(byte != 0 for byte in db[hlen:one_index]):
        raise CryptoError("OAEP: повреждённое дополнение (decryption error)")
    return db[one_index + 1 :]


class RsaService:
    """Пул RSA-пар из JSONL + шифрование/расшифрование OAEP-блоками."""

    def __init__(
        self,
        pairs: list[RsaKeyPair],
        active_key_id: str | None = None,
        hash_func: HashFunc = hash_streebog512,
    ) -> None:
        """Принять непустой пул; активная пара должна присутствовать в пуле."""
        if not pairs:
            raise KeystoreError("пул RSA-ключей пуст")
        self._pairs: dict[str, RsaKeyPair] = {pair.key_id: pair for pair in pairs}
        if len(self._pairs) != len(pairs):
            raise KeystoreError("в пуле есть повторяющиеся id ключей")
        self._hash_func = hash_func
        self.active_key_id = active_key_id if active_key_id is not None else pairs[0].key_id
        if self.active_key_id not in self._pairs:
            raise KeystoreError(f"активный ключ {self.active_key_id} отсутствует в пуле")

    @classmethod
    def from_keystore(
        cls,
        path: Path,
        active_key_id: str,
        hash_func: HashFunc = hash_streebog512,
    ) -> RsaService:
        """Загрузить JSONL-пул (по одной JSON-записи на строку, hex-поля)."""
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise KeystoreError(f"keystore RSA недоступен: {exc}") from exc
        pairs: list[RsaKeyPair] = []
        for line_no, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise KeystoreError(f"keystore RSA, строка {line_no}: битый JSON") from exc
            pairs.append(RsaKeyPair.from_json(record))
        if not pairs:
            raise KeystoreError(f"keystore RSA пуст: {path}")
        return cls(pairs, active_key_id=active_key_id, hash_func=hash_func)

    def key_ids(self) -> list[str]:
        """Все id пар в пуле (порядок следования файла)."""
        return list(self._pairs)

    def max_block_size(self, key_id: str | None = None) -> int:
        """Максимальная длина открытого блока: k - 2*hLen - 2."""
        pair = self._resolve(key_id)
        hlen = len(self._hash_func(b""))
        return pair.modulus_bytes - 2 * hlen - 2

    def _resolve(self, key_id: str | None) -> RsaKeyPair:
        """Найти пару по id; по умолчанию — активная из настроек."""
        chosen = key_id if key_id is not None else self.active_key_id
        pair = self._pairs.get(chosen)
        if pair is None:
            raise KeystoreError(f"RSA-ключ {chosen} не найден в пуле")
        return pair

    def encrypt(self, plaintext: bytes, key_id: str | None = None) -> tuple[bytes, str]:
        """Разбить на блоки, каждый OAEP+RSA; вернуть (цепочка блоков, key_id)."""
        pair = self._resolve(key_id)
        k = pair.modulus_bytes
        max_block = self.max_block_size(pair.key_id)
        blocks = [
            plaintext[i : i + max_block] for i in range(0, len(plaintext), max_block)
        ] or [b""]
        out = bytearray()
        for block in blocks:
            em = oaep_encode(block, k, self._hash_func)
            m = int.from_bytes(em, "big")
            if m >= pair.n:
                raise CryptoError("OAEP: сообщение не помещается в Z_n")
            c = pow(m, pair.e, pair.n)
            out += c.to_bytes(k, "big")
        return bytes(out), pair.key_id

    def decrypt(self, ciphertext: bytes, key_id: str | None = None) -> bytes:
        """Разрезать шифртекст на k-байтные блоки и расшифровать каждый (CRT)."""
        pair = self._resolve(key_id)
        k = pair.modulus_bytes
        if not ciphertext or len(ciphertext) % k != 0:
            raise CryptoError("длина шифртекста кратна длине модуля")
        out = bytearray()
        for i in range(0, len(ciphertext), k):
            c = int.from_bytes(ciphertext[i : i + k], "big")
            if c >= pair.n:
                raise CryptoError("шифртекст вне Z_n")
            em = self._decrypt_block_crt(pair, c).to_bytes(k, "big")
            out += oaep_decode(em, k, self._hash_func)
        return bytes(out)

    @staticmethod
    def _decrypt_block_crt(pair: RsaKeyPair, c: int) -> int:
        """m = c^d mod n через CRT (dmp1/dmq1/iqmp) — в 3-4 раза быстрее full pow."""
        m1 = pow(c, pair.dmp1, pair.p)
        m2 = pow(c, pair.dmq1, pair.q)
        h = pair.iqmp * (m1 - m2) % pair.p
        return m2 + h * pair.q

    @staticmethod
    def decrypt_block_full(pair: RsaKeyPair, c: int) -> int:
        """Эталонное расшифрование без CRT: m = c^d mod n (для тестов/сверки)."""
        return pow(c, pair.d, pair.n)


def count_prime_candidates(bits: int) -> Decimal:
    """π(2^bits) − π(2^(bits−1)) — число простых bits-битного диапазона (оценка).

    Использует разложение x·ln x − y·ln y (без промежуточного переполнения
    при больших x) и применяется для таблицы значений FR-C2 (B.1.4).
    """
    getcontext().prec = 60
    ln2 = Decimal(2).ln()
    upper = Decimal(bits) * ln2  # ln(2^bits)
    lower = Decimal(bits - 1) * ln2
    hi = Decimal(2) ** Decimal(bits)
    lo = Decimal(2) ** Decimal(bits - 1)
    pi_upper = hi / upper
    pi_lower = lo / lower
    return pi_upper - pi_lower


__all__ = [
    "OAEP_OVERHEAD_BYTES",
    "RsaKeyPair",
    "RsaService",
    "count_prime_candidates",
    "oaep_decode",
    "oaep_encode",
]
