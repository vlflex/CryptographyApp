"""Тесты ЭЦП ГОСТ 34.10-2018 (FR-C8/C9): векторы Прил. А.2/А.3, round-trip.

Контрольные примеры воспроизводятся низкоуровневым ``_sign_e_k(d, e, k)`` с
фиксированными хеш-кодом e и случайной точкой k из vectors-файла; кроме того,
проверяются шаги алгоритма II (v, z1, z2) и сериализация r||s little-endian.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.crypto.errors import KeystoreError, SignatureError
from app.crypto.gost_curves import GOST_TEST_CURVE_256, GOST_TEST_CURVE_512, CurveParams
from app.crypto.signature_service import (
    SignatureService,
    SigningKeyPair,
    _sign_e_k,
    _verify_e_k,
    generate_key_pair,
    point_add,
    point_is_on_curve,
    point_mul,
    signature_length,
)

VECTORS_PATH = Path("tests/data/signature_vectors.json")


def _load_vectors() -> dict[str, dict[str, int]]:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


VECTORS = _load_vectors()


# ---------- базовая арифметика кривой ----------


@pytest.mark.parametrize("curve", [GOST_TEST_CURVE_256, GOST_TEST_CURVE_512])
def test_generator_and_public_points_on_curve(curve: CurveParams) -> None:
    assert point_is_on_curve((curve.xp, curve.yp), curve)
    vector = VECTORS[f"gost3410_{curve.byte_len * 8}_A{2 if curve is GOST_TEST_CURVE_256 else 3}"]
    assert point_is_on_curve((vector["xq"], vector["yq"]), curve)
    assert not point_is_on_curve((1, 1), curve)


@pytest.mark.parametrize("curve", [GOST_TEST_CURVE_256, GOST_TEST_CURVE_512])
def test_point_arithmetic_identities(curve: CurveParams) -> None:
    g = (curve.xp, curve.yp)
    assert point_add(g, None, curve) == g
    assert point_add(None, g, curve) == g
    neg_g = (g[0], (-g[1]) % curve.p)
    assert point_add(g, neg_g, curve) is None  # P + (-P) = O
    assert point_mul(0, g, curve) is None
    assert point_mul(1, g, curve) == g
    assert point_mul(curve.q, g, curve) is None  # порядок G равен q
    assert point_mul(2, g, curve) == point_add(g, g, curve)
    assert point_mul(5, g, curve) == point_add(
        point_mul(2, g, curve), point_mul(3, g, curve), curve
    )


# ---------- контрольные примеры ГОСТ 34.10-2018 ----------


@pytest.mark.parametrize(
    ("vector_name", "curve"),
    [("gost3410_256_A2", GOST_TEST_CURVE_256), ("gost3410_512_A3", GOST_TEST_CURVE_512)],
)
def test_gost_annex_vectors_sign(vector_name: str, curve: CurveParams) -> None:
    """Прил. А.2/А.3: dP=Q, kP=C, r=xc mod q, s=(rd+ke) mod q."""
    v = VECTORS[vector_name]
    g = (v["xp"], v["yp"])
    # параметры файла совпадают с gost_curves.py
    assert (curve.p, curve.a, curve.b, curve.q) == (v["p"], v["a"], v["b"], v["q"])
    assert (curve.xp, curve.yp) == g

    d, e, k = v["d"], v["e"], v["k"]
    assert point_mul(d, g, curve) == (v["xq"], v["yq"])  # Q = d*P
    r, s, c_point = _sign_e_k(d, e, k, curve)
    assert c_point == (v["xc"], v["yc"])  # C = k*P
    assert r == v["r"] == v["xc"] % curve.q  # r = x_C mod q
    assert s == v["s"] == (r * d + k * e) % curve.q  # s = (rd + ke) mod q


@pytest.mark.parametrize(
    ("vector_name", "curve"),
    [("gost3410_256_A2", GOST_TEST_CURVE_256), ("gost3410_512_A3", GOST_TEST_CURVE_512)],
)
def test_gost_annex_vectors_verify(vector_name: str, curve: CurveParams) -> None:
    """Алгоритм II (п. 6.3): v=e^-1, z1=sv, z2=-rv, C'=z1P+z2Q, R=x_C' mod q = r."""
    v = VECTORS[vector_name]
    g = (v["xp"], v["yp"])
    e, r, s = v["e"], v["r"], v["s"]
    assert pow(e, -1, curve.q) == v["v"]
    assert s * v["v"] % curve.q == v["z1"]
    assert (-r) * v["v"] % curve.q == v["z2"]
    c_check = point_add(
        point_mul(v["z1"], g, curve),
        point_mul(v["z2"], (v["xq"], v["yq"]), curve),
        curve,
    )
    assert c_check == (v["xc"], v["yc"])
    assert c_check[0] % curve.q == r
    assert _verify_e_k(r, s, e, v["xq"], v["yq"], curve) is True


@pytest.mark.parametrize(
    ("vector_name", "curve"),
    [("gost3410_256_A2", GOST_TEST_CURVE_256), ("gost3410_512_A3", GOST_TEST_CURVE_512)],
)
def test_vector_signature_fails_on_other_message(vector_name: str, curve: CurveParams) -> None:
    """Иной хеш-код e' при тех же r,s не проходит алгоритм II."""
    v = VECTORS[vector_name]
    wrong_e = (v["e"] + 1) % curve.q
    assert _verify_e_k(v["r"], v["s"], wrong_e, v["xq"], v["yq"], curve) is False


# ---------- генерация ключевой пары / keystore ----------


def test_generate_key_pair_512() -> None:
    pair = generate_key_pair(GOST_TEST_CURVE_512)
    assert 0 < pair.d < pair.curve.q
    assert point_is_on_curve(pair.public_point, pair.curve)
    assert point_mul(pair.d, (pair.curve.xp, pair.curve.yp), pair.curve) == pair.public_point


def test_load_or_create_and_reload(tmp_path: Path) -> None:
    key_path = tmp_path / "signature_key.json"
    service = SignatureService.load_or_create(key_path)
    assert key_path.exists()
    record = json.loads(key_path.read_text(encoding="utf-8"))
    assert set(record) == {"d", "Qx", "Qy", "curve_name"}
    assert record["curve_name"] == GOST_TEST_CURVE_512.name
    # повторная загрузка даёт тот же ключ
    reloaded = SignatureService.load_or_create(key_path)
    assert reloaded.public_key == service.public_key
    sig = service.sign(b"persisted key")
    assert reloaded.verify(b"persisted key", sig)


def test_signing_key_pair_from_json_rejects_bad_records() -> None:
    good = generate_key_pair(GOST_TEST_CURVE_256).to_json()
    SigningKeyPair.from_json(good)  # не должно бросать

    bad_missing = dict(good)
    del bad_missing["d"]
    with pytest.raises(KeystoreError):
        SigningKeyPair.from_json(bad_missing)

    bad_d = dict(good, d="0")
    with pytest.raises(KeystoreError):
        SigningKeyPair.from_json(bad_d)

    bad_q = dict(good, Qx="1")  # точка вне кривой
    with pytest.raises(KeystoreError):
        SigningKeyPair.from_json(bad_q)


# ---------- round-trip sign/verify ----------


@pytest.fixture(scope="module")
def service_512() -> SignatureService:
    return SignatureService(generate_key_pair(GOST_TEST_CURVE_512))


@pytest.fixture(scope="module")
def service_256() -> SignatureService:
    return SignatureService(generate_key_pair(GOST_TEST_CURVE_256))


@pytest.mark.parametrize("name_fixture", ["service_512", "service_256"])
def test_roundtrip_multiple_messages(request: pytest.FixtureRequest, name_fixture: str) -> None:
    svc: SignatureService = request.getfixturevalue(name_fixture)
    messages = [
        b"",
        b"x",
        "Сообщение на русском языке — курсовая по ИБ".encode(),
        bytes(range(256)) * 20,  # 5120 байт
    ]
    for message in messages:
        signature = svc.sign(message)
        assert len(signature) == signature_length(svc.curve)
        assert svc.verify(message, signature) is True


def test_signature_serialization_little_endian(service_512: SignatureService) -> None:
    """r||s little-endian: длина 128 (512 бит) / 64 (256 бит); компоненты < q."""
    curve = service_512.curve
    signature = service_512.sign(b"endianness check")
    assert len(signature) == 128
    r = int.from_bytes(signature[:64], "little")
    s = int.from_bytes(signature[64:], "little")
    assert 0 < r < curve.q and 0 < s < curve.q
    # подпись для 256-битной кривой — 64 байта
    svc256 = SignatureService(generate_key_pair(GOST_TEST_CURVE_256))
    assert len(svc256.sign(b"short curve")) == 64
    assert signature_length(GOST_TEST_CURVE_256) == 64
    assert signature_length(GOST_TEST_CURVE_512) == 128


def test_signatures_are_randomized(service_512: SignatureService) -> None:
    message = b"same message, different k"
    assert service_512.sign(message) != service_512.sign(message)


# ---------- tamper ----------


def test_tampered_message_fails(service_512: SignatureService) -> None:
    message = b"original contract text"
    signature = service_512.sign(message)
    assert service_512.verify(message + b"!", signature) is False
    flipped = bytearray(message)
    flipped[0] ^= 0x01
    assert service_512.verify(bytes(flipped), signature) is False


def test_tampered_signature_fails(service_512: SignatureService) -> None:
    message = b"contract to verify"
    signature = service_512.sign(message)
    for index in (0, 10, 63, 64, 100, 127):
        corrupted = bytearray(signature)
        corrupted[index] ^= 0xFF
        assert service_512.verify(message, bytes(corrupted)) is False


def test_verify_wrong_key_fails(service_512: SignatureService) -> None:
    other = SignatureService(generate_key_pair(GOST_TEST_CURVE_512))
    signature = service_512.sign(b"signed by someone else")
    assert other.verify(b"signed by someone else", signature) is False


def test_verify_bad_length_raises(service_512: SignatureService) -> None:
    with pytest.raises(SignatureError):
        service_512.verify(b"msg", b"too-short")
    with pytest.raises(SignatureError):
        service_512.verify(b"msg", b"\x00" * 129)


# ---------- граничные случаи низкого уровня ----------


def test_sign_e_k_rejects_out_of_range() -> None:
    curve = GOST_TEST_CURVE_256
    v = VECTORS["gost3410_256_A2"]
    with pytest.raises(SignatureError):
        _sign_e_k(0, v["e"], v["k"], curve)
    with pytest.raises(SignatureError):
        _sign_e_k(v["d"], v["e"], 0, curve)
    with pytest.raises(SignatureError):
        _sign_e_k(v["d"], curve.q, v["k"], curve)


def test_verify_e_k_rejects_out_of_range_components() -> None:
    curve = GOST_TEST_CURVE_256
    v = VECTORS["gost3410_256_A2"]
    assert _verify_e_k(0, v["s"], v["e"], v["xq"], v["yq"], curve) is False
    assert _verify_e_k(v["r"], curve.q, v["e"], v["xq"], v["yq"], curve) is False
    assert _verify_e_k(v["r"], v["s"], v["e"], 1, 1, curve) is False  # Q вне кривой
