"""Извлечение и верификация параметров ЭЦП из текста ГОСТ 34.10-2018.

Источник:uploads/ГОСТы.docx -> gost_full.txt (извлечённый текст стандарта).
Скрипт решает проблему «слипшихся» индексов основания счисления (a = 7₁₀ / 7₁₆
в docx превращаются в "710" / "716") перекрёстной сверкой десятичной и
шестнадцатеричной записей, затем математически проверяет параметры:
точки на кривой, qP = O, dP = Q, kP = C, r = xc mod q, s = (rd + ke) mod q
и полную проверку подписи по алгоритму II (6.3).

Запуск: python scripts/extract_gost_params.py
Результат: app/crypto/gost_curves.py + tests/data/signature_vectors.json
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
Point = tuple[int, int] | None


def _clean(raw: str) -> str:
    return re.sub(r"[^0-9A-Fa-f]", "", raw)


def collect(text: str, name: str) -> list[str]:
    """Собрать все записи параметра name = ... до запятой/точки."""
    tokens: list[str] = []
    for m in re.finditer(rf"(?m)^{name} = ([0-9A-Fa-f\\\s]+)[.,]", text, re.IGNORECASE):
        tokens.append(_clean(m.group(1)))
    return list(dict.fromkeys(tokens))


def resolve(text: str, name: str) -> int:
    """Найти согласованную пару (десятичная, hex) с учётом индексов 10/16."""
    tokens = collect(text, name)
    decs = [t for t in tokens if t.isdigit()]
    hexes = [t for t in tokens if re.fullmatch(r"[0-9A-Fa-f]+", t)]
    for d in decs:
        for h in hexes:
            for dd in (d, d[:-2]):
                for hh in (h, h[:-2]):
                    if not dd or not hh:
                        continue
                    try:
                        if int(dd, 10) == int(hh, 16):
                            return int(dd, 10)
                    except ValueError:
                        continue
    raise ValueError(f"не удалось согласовать параметр {name}: {tokens}")


def ec_add(p: int, a: int, pt1: Point, pt2: Point) -> Point:
    """Сложение точек короткой формы Вейерштрасса над Fp (аффинно)."""
    if pt1 is None:
        return pt2
    if pt2 is None:
        return pt1
    x1, y1 = pt1
    x2, y2 = pt2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if pt1 == pt2:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return x3, y3


def ec_mul(p: int, a: int, k: int, pt: Point) -> Point:
    """Скалярное умножение double-and-add."""
    result: Point = None
    addend = pt
    while k:
        if k & 1:
            result = ec_add(p, a, result, addend)
        addend = ec_add(p, a, addend, addend)
        k >>= 1
    return result


def on_curve(p: int, a: int, b: int, pt: Point) -> bool:
    assert pt is not None
    x, y = pt
    return (y * y - x * x * x - a * x - b) % p == 0


def extract_example(section: str) -> dict[str, int]:
    names = ["p", "a", "b", "m", "q", "xp", "yp", "d", "xq", "yq",
             "e", "k", "xc", "yc", "r", "s", "v", "z1", "z2"]
    return {name: resolve(section, name) for name in names}


def verify_example(v: dict[str, int]) -> None:
    p, a, b, q = v["p"], v["a"], v["b"], v["q"]
    P: Point = (v["xp"], v["yp"])
    Q: Point = (v["xq"], v["yq"])
    C: Point = (v["xc"], v["yc"])
    assert on_curve(p, a, b, P), "P не на кривой"
    assert on_curve(p, a, b, Q), "Q не на кривой"
    assert on_curve(p, a, b, C), "C не на кривой"
    assert v["m"] == q, "ожидался кофактор 1 (m == q)"
    assert ec_mul(p, a, q, P) is None, "qP != O"
    assert ec_mul(p, a, v["d"], P) == Q, "dP != Q"
    assert ec_mul(p, a, v["k"], P) == C, "kP != C"
    assert v["r"] == v["xc"] % q, "r != xc mod q"
    assert v["s"] == (v["r"] * v["d"] + v["k"] * v["e"]) % q, "s != (rd+ke) mod q"
    # Алгоритм II (6.3)
    assert v["v"] == pow(v["e"], -1, q), "v != e^-1 mod q"
    assert v["z1"] == v["s"] * v["v"] % q, "z1 != sv mod q"
    assert v["z2"] == (-v["r"] * v["v"]) % q, "z2 != -rv mod q"
    C2 = ec_add(p, a, ec_mul(p, a, v["z1"], P), ec_mul(p, a, v["z2"], Q))
    assert C2 == C, "z1P + z2Q != C"
    assert C2 is not None and C2[0] % q == v["r"], "R != r"


def main() -> None:
    text = (ROOT / "gost_full.txt").read_text(encoding="utf-8")
    part3410 = text.split("\nГОСТ 34.11-2018\n")[0]
    sec256 = part3410.split("А.2 Пример 1")[1].split("А.3 Пример 2")[0]
    sec512 = part3410.split("А.3 Пример 2")[1]
    v256 = extract_example(sec256)
    v512 = extract_example(sec512)
    verify_example(v256)
    print("А.2 (256 бит): все проверки пройдены, p.bit_length =", v256["p"].bit_length())
    verify_example(v512)
    print("А.3 (512 бит): все проверки пройдены, p.bit_length =", v512["p"].bit_length())

    data_dir = ROOT / "tests" / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "signature_vectors.json").write_text(
        json.dumps({"gost3410_256_A2": v256, "gost3410_512_A3": v512}, indent=2),
        encoding="utf-8",
    )

    def fmt(name: str, value: int) -> str:
        return f'    {name}=0x{value:X},'

    lines = [
        '"""Параметры тестовых кривых ГОСТ 34.10-2018 (Приложение А).',
        "",
        "Источник: официальный текст ГОСТ 34.10-2018, Прил. А.2 (256 бит) и",
        "А.3 (512 бит). Значения извлечены scripts/extract_gost_params.py из",
        "uploads/ГОСТы.docx и верифицированы: десятичная и шестнадцатеричная",
        "записи совпали, точки лежат на кривой, qP = O, dP = Q, kP = C,",
        "r = xc mod q, s = (r*d + k*e) mod q, проверка по алгоритму II (6.3).",
        "",
        "Это ПУБЛИЧНЫЕ параметры контрольных примеров стандарта; секретным",
        "является только ключ подписи d, который генерируется приложением.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass",
        "",
        "",
        "@dataclass(frozen=True)",
        "class CurveParams:",
        '    """Параметры схемы ЭЦП по ГОСТ 34.10-2018, п. 5.3."""',
        "",
        "    name: str",
        "    p: int",
        "    a: int",
        "    b: int",
        "    m: int",
        "    q: int",
        "    xp: int",
        "    yp: int",
        "",
        "    @property",
        "    def byte_len(self) -> int:",
        '        """Длина октетной строки числа (l/8 по п. 5.3)."""',
        "        return (self.q.bit_length() + 7) // 8",
        "",
        "",
    ]
    for const, v, title in (
        ("GOST_TEST_CURVE_256", v256, "Прил. А.2, 256 бит (2^254 < q < 2^256, l=256)"),
        ("GOST_TEST_CURVE_512", v512, "Прил. А.3, 512 бит (2^508 < q < 2^512, l=512)"),
    ):
        lines.append(f"{const} = CurveParams(  # {title}")
        lines.append(f'    name="{const.lower()}",')
        for key in ("p", "a", "b", "m", "q", "xp", "yp"):
            lines.append(fmt(key, v[key]))
        lines.append(")")
        lines.append("")
    out = ROOT / "app" / "crypto" / "gost_curves.py"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print("записано:", out)
    print("записано:", data_dir / "signature_vectors.json")


if __name__ == "__main__":
    main()
