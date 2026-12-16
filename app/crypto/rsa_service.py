"""RSA-32768 (FR-C1, B.1.2): OAEP поверх Стрибог-512, CRT, блокирование.

Схема (docs/plan.md B.1.2):
  * пул пар из keystore/rsa_keys.jsonl (JSONL, hex-поля: n,e,d,p,q,dmp1,dmq1,iqmp);
  * активная пара — ACTIVE_RSA_KEY_ID из настроек;
  * OAEP (RFC 8017 п. 7.1.1) с хэшем Стрибог-512 по умолчанию (hash_func
    параметризуется для кросс-проверки с hashlib/cryptography в тестах);
  * разбиение на блоки: max_block = k - 2*hlen - 2 (32768 бит: 4096-130=3966);
  * расшифрование ускорено CRT (dmp1, dmq1, iqmp), сверка с полным pow.

Арифметика — чистый Python (int.bit_length/pow), без сторонних библиотек:
курсовая требует собственной реализации примитивов поверх CSPRNG.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from app.crypto.errors import CryptoError, KeystoreError
from app.crypto.streebog_service import hash_streebog512

# Тип хэш-функции: bytes -> digest(bytes). Стрибог-512 и hashlib-объекты.
HashFunc = Callable[[bytes], bytes]


@dataclass(frozen=True)
class RsaKeyPair:
    """Пара ключей RSA со всеми CRT-компонентами (числа, не октеты)."""

    key_id: str
    bits: int
    n: int
    e: int
    d: int
    p: int
    q: int
    dmp1: int
    dmq1: int
    iqmp: int

    @property
    def k(self) -> int:
        """Длина модуля k в байтах (RFC 8017, п. 3.1)."""
        return (self.n.bit_length() + 7) // 8


def _load_pair(obj: dict[str, str]) -> RsaKeyPair:
    """Разобрать JSONL-строку пула; hex-поля -> int, проверка целостности."""
    try:
        pair = RsaKeyPair(
            key_id=str(obj["id"]),
            bits=int(obj["bits"]),
            n=int(obj["n"], 16),
            e=int(obj["e"], 16),
            d=int(obj["d"], 16),
            p=int(obj["p"], 16),
            q=int(obj["q"], 16),
            dmp1=int(obj["dmp1"], 16),
            dmq1=int(obj["dmq1"], 16),
            iqmp=int(obj["iqmp"], 16),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise KeystoreError(f"RSA-пара повреждена: {exc}") from exc
    if pair.p * pair.q != pair.n or not math.isqrt(pair.n) ** 2 < pair.n:
        raise KeystoreError(f"RSA-пара {pair.key_id}: n != p*q")
    return pair


class RsaService:
    """Шифрование/расшифрование RSA-OAEP(Стрибог-512) по пулу ключей."""

    def __init__(
        self,
        pairs: dict[str, RsaKeyPair],
        active_key_id: str,
        hash_func: HashFunc = hash_streebog512,
    ) -> None:
        if not pairs:
            raise KeystoreError("пул RSA пуст")
        if active_key_id not in pairs:
            raise KeystoreError(f"активный ключ {active_key_id} отсутствует в пуле")
        self._pairs = pairs
        self._active_key_id = active_key_id
        self._hash = hash_func

    # ---------- загрузка ----------

    @classmethod
    def from_keystore(
        cls,
        path: Path,
        active_key_id: str,
        hash_func: HashFunc = hash_streebog512,
    ) -> RsaService:
        """Загрузить JSONL-пул (по одной JSON-паре на строку, пустые строки ок)."""
        pairs: dict[str, RsaKeyPair] = {}
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise KeystoreError(f"keystore RSA недоступен: {exc}") from exc
        for lineno, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise KeystoreError(f"keystore RSA, строка {lineno}: {exc}") from exc
            pair = _load_pair(obj)
            pairs[pair.key_id] = pair
        return cls(pairs, active_key_id, hash_func=hash_func)

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    @property
    def key_ids(self) -> tuple[str, ...]:
        return tuple(self._pairs)

    def _pair(self, key_id: str | None) -> RsaKeyPair:
        return self._pairs[key_id if key_id is not None else self._active_key_id]

    # ---------- OAEP (RFC 8017 п. 7.1.1) ----------

    def _hlen(self) -> int:
        return len(self._hash(b""))

    def _mgf1(self, seed: bytes, length: int) -> bytes:
        """MGF1 (RFC 8017 п. B.2.1) на том же хэше, что и OAEP-Label/Hash."""
        hlen = self._hlen()
        if length > 2**32 * hlen:
            raise CryptoError("MGF1: запросил слишком длинный выход")
        out = bytearray()
        for counter in range(math.ceil(length / hlen)):
            out += self._hash(seed + counter.to_bytes(4, "big"))
        return bytes(out[:length])

    def _oaep_encode(self, message: bytes, k: int) -> int:
        """EM = maskedSeed || maskedData, L = 0x00||hash('')||PS (п. 7.1.1 EME-OAEP)."""
        hlen = self._hlen()
        if len(message) > k - 2 * hlen - 2:
            raise CryptoError("OAEP: сообщение длиннее максимально возможного блока")
        l_hash = self._hash(b"")
        ps_len = k - len(message) - 2 * hlen - 2
        encoded = b"\x00" + l_hash + b"\x00" * ps_len + message
        seed = secrets.token_bytes(hlen)
        db_mask = self._mgf1(seed, k - hlen - 1)
        masked_db = bytes(a ^ b for a, b in zip(encoded, db_mask, strict=True))
        seed_mask = self._mgf1(masked_db, hlen)
        masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask, strict=True))
        em = masked_seed + masked_db
        return int.from_bytes(em, "big")

    def _oaep_decode(self, em_int: int, k: int) -> bytes:
        """Проверка и обратное преобразование EME-OAEP (п. 7.1.1 D)."""
        hlen = self._hlen()
        em = em_int.to_bytes(k, "big")
        if len(em) < 2 * hlen + 2:
            raise CryptoError("OAEP: блок слишком короткий")
        masked_seed, masked_db = em[:hlen], em[hlen:]
        seed = bytes(a ^ b for a, b in zip(masked_seed, self._mgf1(masked_db, hlen), strict=True))
        db_mask = self._mgf1(seed, len(masked_db))
        db = bytes(a ^ b for a, b in zip(masked_db, db_mask, strict=True))
        l_hash = self._hash(b"")
        if db[0] != 0x00 or db[1 : 1 + hlen] != l_hash:
            raise CryptoError("OAEP: некорректный блок (повреждён или чужой ключ)")
        one_pos = db.find(0x01, 1 + hlen)
        if one_pos == -1:
            raise CryptoError("OAEP: разделитель 0x01 не найден")
        if any(byte != 0x00 for byte in db[1 + hlen : one_pos]):
            raise CryptoError("OAEP: в padding есть ненулевые байты")
        return db[one_pos + 1 :]

    # ---------- примитивы ----------

    @staticmethod
    def _crt_decrypt(c: int, pair: RsaKeyPair) -> int:
        """m = c^d mod n через CRT (dmp1, dmq1, iqmp) — быстрее полного pow."""
        m1 = pow(c, pair.dmp1, pair.p)
        m2 = pow(c, pair.dmq1, pair.q)
        h = ((m1 - m2) * pair.iqmp) % pair.p
        return m2 + h * pair.q

    def encrypt_block(self, block: bytes, pair: RsaKeyPair) -> bytes:
        """OAEP-кодирование -> m^e mod n -> big-endian длиной k байт."""
        m = self._oaep_encode(block, pair.k)
        if m >= pair.n:  # маловероятно (старший байт EM = 0), но по RFC 8017
            raise CryptoError("OAEP: значение сообщения не меньше модуля")
        c = pow(m, pair.e, pair.n)
        return c.to_bytes(pair.k, "big")

    def decrypt_block(self, block: bytes, pair: RsaKeyPair, *, use_crt: bool = True) -> bytes:
        """c^d mod n (CRT или полный pow) -> OAEP-декодирование."""
        if len(block) != pair.k:
            raise CryptoError(f"блок шифртекста должен быть {pair.k} байт")
        c = int.from_bytes(block, "big")
        if c >= pair.n:
            raise CryptoError("шифртекст вне диапазона Z_n")
        m = self._crt_decrypt(c, pair) if use_crt else pow(c, pair.d, pair.n)
        return self._oaep_decode(m, pair.k)

    # ---------- публичный API (блоки) ----------

    @property
    def max_block_size(self) -> int:
        """Максимум байт открытого текста на один блок OAEP: k - 2*hlen - 2."""
        pair = self._pair(None)
        return pair.k - 2 * self._hlen() - 2

    def encrypt(self, plaintext: bytes, key_id: str | None = None) -> tuple[bytes, str]:
        """Зашифровать произвольный вход блоками OAEP; вернуть (ct, key_id).

        Шифртекст — конкатенация k-байтных блоков; длина всегда кратна k.
        """
        pair = self._pair(key_id)
        max_block = pair.k - 2 * self._hlen() - 2
        if max_block <= 0:
            raise KeystoreError("модуль слишком мал для OAEP с этим хэшем")
        blocks = [
            plaintext[i : i + max_block] for i in range(0, len(plaintext), max_block)
        ] or [b""]
        ciphertext = b"".join(self.encrypt_block(b, pair) for b in blocks)
        return ciphertext, pair.key_id

    def decrypt(self, ciphertext: bytes, key_id: str | None = None) -> bytes:
        """Расшифровать конкатенацию блоков (CRT) обратно в открытый текст."""
        pair = self._pair(key_id)
        if not ciphertext or len(ciphertext) % pair.k != 0:
            raise CryptoError("длина шифртекста кратна размеру модуля")
        out = bytearray()
        for i in range(0, len(ciphertext), pair.k):
            out += self.decrypt_block(ciphertext[i : i + pair.k], pair)
        return bytes(out)


def sha512_digest(data: bytes) -> bytes:
    """SHA-512 как HashFunc — для кросс-проверки OAEP с библиотекой cryptography."""
    return hashlib.sha512(data).digest()


__all__ = ["RsaKeyPair", "RsaService", "HashFunc", "sha512_digest"]
