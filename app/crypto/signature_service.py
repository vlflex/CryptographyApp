"""ЭЦП ГОСТ 34.10-2018 (FR-C8, FR-C9, B.4): арифметика кривой, подпись, проверка.

Реализация по официальному тексту стандарта:
  * п. 5.2 — группа точек эллиптической кривой E(F_p): y^2 = x^3 + a*x + b;
    сложение/удвоение через наклон λ (обратный элемент по модулю p);
  * п. 5.3 — параметры: рабочая кривая 512 бит (Прил. А.3), хэш Стрибог-512
    (2^508 < q < 2^512 ⇒ l = 512);
  * п. 6.2 (алгоритм I) — формирование: e = α mod q, случайное k ∈ [1,q−1],
    C = kP, r = x_C mod q, s = (r·d + k·e) mod q; повтор при r=0 или s=0;
  * п. 6.3 (алгоритм II) — проверка: v = e^{-1} mod q, z1 = s·v mod q,
    z2 = (−r)·v mod q, C = z1·P + z2·Q, R = x_C mod q, верно если R = r;
  * п. 5.4 / RFC 4491 — сериализация подписи r || s little-endian
    (младшие биты справа), 128 байт для 512-битной кривой.

Ключ подписи хранится в keystore/signature_key.json (d, Qx, Qy, curve_name);
генерация — secrets (CSPRNG). Контрольные примеры Прил. А.2/А.3 воспроизводятся
низкоуровневым _sign_e_k(d, e, k) с фиксированными e и k (tests/data).
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.constants import SIGNATURE_BYTES
from app.crypto.errors import KeystoreError, SignatureError
from app.crypto.gost_curves import GOST_TEST_CURVE_256, GOST_TEST_CURVE_512, CurveParams
from app.crypto.streebog_service import hash_streebog512

# Точка в аффинных координатах; бесконечно удалённая точка O кодируется None.
Point = tuple[int, int] | None

CURVES: dict[str, CurveParams] = {
    GOST_TEST_CURVE_256.name: GOST_TEST_CURVE_256,
    GOST_TEST_CURVE_512.name: GOST_TEST_CURVE_512,
}


def point_is_on_curve(point: Point, curve: CurveParams) -> bool:
    """Проверка принадлежности точки кривой y^2 ≡ x^3 + a·x + b (mod p), п. 5.2."""
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x % curve.p * x + curve.a * x + curve.b)) % curve.p == 0


def point_add(p1: Point, p2: Point, curve: CurveParams) -> Point:
    """Сложение точек (ГОСТ 34.10-2018, п. 5.2): через наклон λ по модулю p."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % curve.p == 0:  # P + (−P) = O
            return None
        # Удвоение: λ = (3x^2 + a) / (2y)
        lam = (3 * x1 * x1 + curve.a) * pow(2 * y1, -1, curve.p) % curve.p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, curve.p) % curve.p
    x3 = (lam * lam - x1 - x2) % curve.p
    y3 = (lam * (x1 - x3) - y1) % curve.p
    return (x3, y3)


def point_mul(k: int, point: Point, curve: CurveParams) -> Point:
    """Скалярное умножение двоичным методом «double-and-add» (left-to-right)."""
    if point is None or k % curve.q == 0:
        return None
    result: Point = None
    for bit in bin(k)[2:]:
        result = point_add(result, result, curve)
        if bit == "1":
            result = point_add(result, point, curve)
    return result


@dataclass(frozen=True)
class SigningKeyPair:
    """Пара ключей ЭЦП: секрет d и открытая точка Q = d·P."""

    d: int
    qx: int
    qy: int
    curve: CurveParams

    @property
    def public_point(self) -> Point:
        return (self.qx, self.qy)

    def to_json(self) -> dict[str, Any]:
        """Сериализация в keystore: hex-числа + имя кривой."""
        return {
            "d": f"{self.d:x}",
            "Qx": f"{self.qx:x}",
            "Qy": f"{self.qy:x}",
            "curve_name": self.curve.name,
        }

    @classmethod
    def from_json(cls, record: dict[str, Any]) -> SigningKeyPair:
        """Загрузка из JSON (keystore/signature_key.json)."""
        try:
            curve = CURVES[str(record["curve_name"])]
            pair = cls(
                d=int(str(record["d"]), 16),
                qx=int(str(record["Qx"]), 16),
                qy=int(str(record["Qy"]), 16),
                curve=curve,
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise KeystoreError(f"некорректный ключ ЭЦП: {exc}") from exc
        if not 0 < pair.d < curve.q:
            raise KeystoreError("секретный ключ d вне диапазона [1, q-1]")
        if not point_is_on_curve(pair.public_point, curve):
            raise KeystoreError("открытый ключ Q не лежит на кривой")
        if point_mul(pair.d, (curve.xp, curve.yp), curve) != pair.public_point:
            raise KeystoreError("Q != d*P: пара ключей не согласована")
        return pair


def generate_key_pair(curve: CurveParams = GOST_TEST_CURVE_512) -> SigningKeyPair:
    """Генерация пары: d ← CSPRNG[1, q−1], Q = d·P (п. 6.1, шаг 3)."""
    d = secrets.randbelow(curve.q - 1) + 1
    q_point = point_mul(d, (curve.xp, curve.yp), curve)
    assert q_point is not None  # d ∈ [1, q−1], порядок P равен q
    return SigningKeyPair(d=d, qx=q_point[0], qy=q_point[1], curve=curve)


def _int_to_le(value: int, length: bytes | CurveParams) -> bytes:
    """Октетная строка little-endian длины l/8 (п. 5.4, RFC 4491)."""
    size = length.byte_len if isinstance(length, CurveParams) else len(length)
    return value.to_bytes(size, "little")


def _le_to_int(data: bytes) -> int:
    """Октетная строка little-endian → целое (младшие байты слева)."""
    return int.from_bytes(data, "little")


def _check_e(e: int, curve: CurveParams) -> None:
    if not 0 <= e < curve.q:
        raise SignatureError("хеш-код e вне диапазона [0, q-1]")


def _sign_e_k(d: int, e: int, k: int, curve: CurveParams) -> tuple[int, int, Point]:
    """Алгоритм I (п. 6.2) с фиксированными e и k — для контрольных примеров.

    Возвращает (r, s, C); вызывающий отвечает за повтор при r=0/s=0
    (для векторов ГОСТ повторов нет). Низкоуровневый метод, тесты сверяют
    r, s и координаты C=c*kP с Прил. А.2/А.3.
    """
    if not 0 < d < curve.q:
        raise SignatureError("ключ d вне диапазона [1, q-1]")
    _check_e(e, curve)
    if not 0 < k < curve.q:
        raise SignatureError("k вне диапазона [1, q-1]")
    c_point = point_mul(k, (curve.xp, curve.yp), curve)
    if c_point is None:
        raise SignatureError("k*P = O: выберите другое k")
    r = c_point[0] % curve.q
    s = (r * d + k * e) % curve.q
    return r, s, c_point


def _verify_e_k(r: int, s: int, e: int, qx: int, qy: int, curve: CurveParams) -> bool:
    """Алгоритм II (п. 6.3) с фиксированным e: шаги 1–7 без вычисления хэша."""
    if not 0 < r < curve.q or not 0 < s < curve.q:  # шаг 1
        return False
    if not point_is_on_curve((qx, qy), curve):  # шаг 2
        return False
    v = pow(e, -1, curve.q)  # шаг 4 (шаг 3: тривиален при e > 0)
    z1 = s * v % curve.q  # шаг 5
    z2 = (-r) * v % curve.q  # шаг 6
    c_point = point_add(
        point_mul(z1, (curve.xp, curve.yp), curve),
        point_mul(z2, (qx, qy), curve),
        curve,
    )
    if c_point is None:  # шаг 7
        return False
    big_r = c_point[0] % curve.q
    return big_r == r


class SignatureService:
    """ЭЦП поверх Стрибог-512: sign(message) / verify(message, signature)."""

    def __init__(self, key_pair: SigningKeyPair) -> None:
        """Принять готовую пару; рабочая кривая берётся из неё."""
        self._pair = key_pair

    @property
    def curve(self) -> CurveParams:
        return self._pair.curve

    @property
    def public_key(self) -> tuple[int, int]:
        """Открытый ключ (Qx, Qy) — публикуется в PDF/`.sig` (FR-U5)."""
        return (self._pair.qx, self._pair.qy)

    @classmethod
    def load_or_create(
        cls, path: Path, curve: CurveParams = GOST_TEST_CURVE_512
    ) -> SignatureService:
        """Загрузить keystore/signature_key.json либо создать и сохранить новый ключ."""
        if path.exists():
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise KeystoreError(f"ключ ЭЦП повреждён: {exc}") from exc
            return cls(SigningKeyPair.from_json(record))
        service = cls(generate_key_pair(curve))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(service._pair.to_json(), indent=2), encoding="utf-8")
        return service

    def sign(self, message: bytes) -> bytes:
        """Подписать сообщение: вернуть r||s little-endian (128 байт для 512 бит).

        Шаги 1–6 п. 6.2; случайное k обновляется до получения r ≠ 0 и s ≠ 0.
        """
        curve = self._pair.curve
        e = _le_to_int(hash_streebog512(message)[: curve.byte_len]) % curve.q
        _check_e(e, curve)
        while True:  # шаг 2: k ← CSPRNG[1, q−1]
            k = secrets.randbelow(curve.q - 1) + 1
            r, s, _ = _sign_e_k(self._pair.d, e, k, curve)
            if r != 0 and s != 0:  # шаги 4–5: повторы при нулевых компонентах
                break
        return _int_to_le(r, curve) + _int_to_le(s, curve)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Проверить подпись (п. 6.3); False — при любом несоответствии."""
        curve = self._pair.curve
        expected_len = 2 * curve.byte_len
        if len(signature) != expected_len:
            raise SignatureError(
                f"длина подписи {len(signature)} != {expected_len} байт (r||s LE)"
            )
        r = _le_to_int(signature[: curve.byte_len])
        s = _le_to_int(signature[curve.byte_len :])
        e = _le_to_int(hash_streebog512(message)[: curve.byte_len]) % curve.q
        return _verify_e_k(r, s, e, self._pair.qx, self._pair.qy, curve)


def signature_length(curve: CurveParams = GOST_TEST_CURVE_512) -> int:
    """Длина сериализованной подписи: 2·l/8 октетов (для 512 бит — 128)."""
    length = 2 * curve.byte_len
    if curve is GOST_TEST_CURVE_512:
        assert length == SIGNATURE_BYTES, "константа SIGNATURE_BYTES разошлась с кривой"
    return length


__all__ = [
    "CURVES",
    "GOST_TEST_CURVE_256",
    "GOST_TEST_CURVE_512",
    "Point",
    "SignatureService",
    "SigningKeyPair",
    "_sign_e_k",
    "_verify_e_k",
    "generate_key_pair",
    "point_add",
    "point_is_on_curve",
    "point_mul",
    "signature_length",
]
