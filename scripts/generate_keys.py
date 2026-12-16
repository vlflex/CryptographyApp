"""Генератор keystore: RSA-пары (JSONL) и пул ключей Кузнечика (JSON).

Разработка: python scripts/generate_keys.py --pairs 21 --key-bits 2048
Сервер (32768 бит, нужен gmpy2): python scripts/generate_keys.py --pairs 25 --key-bits 32768
Пул Кузнечика: python scripts/generate_keys.py --kuznechik-pool keystore/kuznechik_pool.json

Формат строки RSA JSONL: id, bits, created_at, gen_seconds, n, e, d, p, q,
dmp1, dmq1, iqmp — все числа hex-строки без 0x. Возобновление по числу строк.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.constants import RSA_PUBLIC_EXPONENT  # noqa: E402
from app.core.logging_setup import setup_logging  # noqa: E402

try:
    import gmpy2

    HAVE_GMPY2 = True
except ImportError:
    HAVE_GMPY2 = False

MR_ROUNDS = 40
SIEVE_LIMIT = 10_000
KUZNECHIK_POOL_SIZE = 20


def small_primes(limit: int) -> list[int]:
    """Решето Эратосфена для отсева кандидатов."""
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [i for i in range(limit) if sieve[i]]


SMALL_PRIMES = small_primes(SIEVE_LIMIT)


def is_probable_prime(n: int) -> bool:
    """Миллер—Рабин: gmpy2 (BPSW+MR) либо чистый Python со случайными базами."""
    if HAVE_GMPY2:
        return bool(gmpy2.is_prime(n, MR_ROUNDS))
    if n < 2:
        return False
    for p in SMALL_PRIMES[:168]:
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(MR_ROUNDS):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int) -> int:
    """Случайное простое заданной битности: старшие два бита и нечётность."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if candidate % RSA_PUBLIC_EXPONENT == 1:
            continue
        if any(candidate % p == 0 for p in SMALL_PRIMES):
            continue
        if is_probable_prime(candidate):
            return candidate


def gen_pair(bits: int, index: int) -> dict[str, str | int | float]:
    """Сгенерировать и проверить пару RSA; вернуть запись keystore."""
    started = time.monotonic()
    half = bits // 2
    e = RSA_PUBLIC_EXPONENT
    while True:
        p = gen_prime(half)
        q = gen_prime(bits - half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        d = pow(e, -1, phi)
        break
    dmp1 = d % (p - 1)
    dmq1 = d % (q - 1)
    iqmp = pow(q, -1, p)
    # Проверки корректности пары.
    assert n == p * q and n.bit_length() == bits
    assert e * d % phi == 1
    message = 42
    cipher = pow(message, e, n)
    m1 = pow(cipher, dmp1, p)
    m2 = pow(cipher, dmq1, q)
    h = iqmp * (m1 - m2) % p
    assert m2 + h * q == message, "CRT round-trip не прошёл"
    assert pow(cipher, d, n) == message, "full-exponent round-trip не прошёл"
    return {
        "id": f"rsa-{bits}-{index:02d}",
        "bits": bits,
        "created_at": datetime.now(UTC).isoformat(),
        "gen_seconds": round(time.monotonic() - started, 3),
        "n": f"{n:x}",
        "e": f"{e:x}",
        "d": f"{d:x}",
        "p": f"{p:x}",
        "q": f"{q:x}",
        "dmp1": f"{dmp1:x}",
        "dmq1": f"{dmq1:x}",
        "iqmp": f"{iqmp:x}",
    }


def generate_rsa(pairs: int, bits: int, out: Path, log_file: Path) -> None:
    """Дописать пары в JSONL (возобновление по числу существующих строк)."""
    logger = setup_logging(log_file, "keygen")
    logger.info("gmpy2: %s", "да" if HAVE_GMPY2 else "нет (чистый Python)")
    out.parent.mkdir(parents=True, exist_ok=True)
    existing = out.read_text(encoding="utf-8").splitlines() if out.exists() else []
    start = len(existing)
    logger.info("Уже строк: %d, генерируем до %d (битность %d)", start, pairs, bits)
    with out.open("a", encoding="utf-8") as fh:
        for index in range(start + 1, pairs + 1):
            record = gen_pair(bits, index)
            fh.write(json.dumps(record) + "\n")
            fh.flush()
            logger.info("Пара %s готова за %.1f с", record["id"], record["gen_seconds"])


def generate_kuznechik_pool(out: Path, log_file: Path) -> None:
    """Пул 20+20 раздельных ключей Кузнечика (enc и mac), активный K01."""
    logger = setup_logging(log_file, "keygen")
    enc = {f"K{i:02d}": secrets.token_hex(32) for i in range(1, KUZNECHIK_POOL_SIZE + 1)}
    mac = {f"K{i:02d}": secrets.token_hex(32) for i in range(1, KUZNECHIK_POOL_SIZE + 1)}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps({"enc": enc, "mac": mac, "active": "K01"}, indent=2), encoding="utf-8"
    )
    logger.info("Пул Кузнечика записан: %s (20 enc + 20 mac)", out)


def main() -> None:
    """CLI-точка входа."""
    parser = argparse.ArgumentParser(description="Генератор keystore")
    parser.add_argument("--pairs", type=int, default=0, help="число RSA-пар")
    parser.add_argument("--key-bits", type=int, default=2048)
    parser.add_argument("--out", type=Path, default=Path("keystore/rsa_keys.jsonl"))
    parser.add_argument("--kuznechik-pool", type=Path, default=None)
    parser.add_argument("--log-file", type=Path, default=Path("logs/keygen.log"))
    args = parser.parse_args()
    if args.pairs:
        generate_rsa(args.pairs, args.key_bits, args.out, args.log_file)
    if args.kuznechik_pool:
        generate_kuznechik_pool(args.kuznechik_pool, args.log_file)
    if not args.pairs and not args.kuznechik_pool:
        parser.error("укажите --pairs и/или --kuznechik-pool")


if __name__ == "__main__":
    main()
