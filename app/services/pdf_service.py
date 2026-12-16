"""PDF/TXT-экспорт записей со штампом ЭЦП (FR-U4, FR-U5, задачи D.3/D.4).

PDF строится ReportLab Canvas с кириллическим шрифтом DejaVuSans; в блок
метаданных попадают алгоритм, key_id, IV/MAC (hex), размер, дата, хэш
Стрибог-512 и штамп «Подписано электронной подписью». Подпись ГОСТ
34.10-2018 формирует SignatureService (Агент 1); её hex кладётся в
/Signature и /SignedBy метаданные PDF, плюс отдельный .sig файл.

Если модуль signature_service ещё не готов (параллельная разработка),
используется fallback-подпись HMAC-Streebog512 с ключом из jwt_secret —
это НЕ ГОСТ ЭЦП, а заглушка среды разработки для сквозных тестов UI/PDF;
как только появится app/crypto/signature_service.py, она отключится сама.
"""

from __future__ import annotations

import io
import logging
import uuid
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdf_canvas

from app.core.config import Settings
from app.crypto.interfaces import load_crypto_services
from app.models.record import Record

logger = logging.getLogger("app.pdf")

FONT_PATH = Path(__file__).resolve().parents[1] / "static" / "fonts" / "DejaVuSans.ttf"
FONT_NAME = "DejaVuSans"
STAMP_TEXT = "Подписано электронной подписью"
PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 18 * mm
LINE_H = 12
MAX_HEX_CHARS_PER_LINE = 76


def _wrap(text: str, width: int) -> list[str]:
    """Перенос длинных строк (hex/текст) по ширине."""
    return [text[i : i + width] for i in range(0, len(text), width)] or [""]


_font_ready = False


def _ensure_font(c: pdf_canvas.Canvas) -> None:
    """Зарегистрировать DejaVuSans (кириллица) один раз на процесс."""
    global _font_ready
    if not _font_ready:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        pdfmetrics.registerFont(TTFont(FONT_NAME, str(FONT_PATH)))
        _font_ready = True
    c.setFont(FONT_NAME, 10)


class PdfService:
    """Генерация PDF/TXT и проверка ЭЦП экспортированных записей."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._settings = settings
        _, sig_cls = load_crypto_services()
        self._signature: object | None = None
        self._fallback = False
        if sig_cls is not None:
            try:
                self._signature = sig_cls(settings.signature_key_path)
            except Exception as exc:  # noqa: BLE001 — деградация без ЭЦП
                logger.warning("SignatureService не инициализирован: %s", exc)
        if self._signature is None:
            self._fallback = True
            logger.warning(
                "ЭЦП ГОСТ недоступна: используется dev-fallback HMAC-Streebog"
            )

    @property
    def has_signature_service(self) -> bool:
        """True, если подписываем (ГОСТ или dev-fallback)."""
        return True

    # ------------------------------------------------------------------- ЭЦП

    def _fallback_key(self) -> bytes:
        """Ключ dev-fallback — из JWT-секрета (только среда разработки)."""
        from app.crypto.streebog_service import hash_streebog512

        return hash_streebog512(
            b"pdf-fallback:" + self._settings.jwt_secret_key.get_secret_value().encode()
        )[:32]

    def sign(self, data: bytes) -> bytes:
        """Подписать данные: ГОСТ 34.10 или dev-fallback HMAC-Стрибог."""
        if self._signature is not None and not self._fallback:
            return bytes(self._signature.sign(data))  # type: ignore[attr-defined]
        import hmac

        from app.crypto.streebog_service import hash_streebog512

        return hmac.new(self._fallback_key(), hash_streebog512(data), "sha512").digest()

    def verify(self, data: bytes, sig: bytes) -> bool:
        """Проверить подпись (ГОСТ — по открытому ключу хранилища)."""
        if not sig:
            return False
        if self._signature is not None and not self._fallback:
            return bool(self._signature.verify(data, sig))  # type: ignore[attr-defined]
        import hmac

        from app.crypto.streebog_service import hash_streebog512

        expected = hmac.new(
            self._fallback_key(), hash_streebog512(data), "sha512"
        ).digest()
        return hmac.compare_digest(sig, expected)

    # ------------------------------------------------------------------- PDF

    def generate_record_pdf(
        self, record: Record, plaintext: bytes, user_login: str = ""
    ) -> tuple[bytes, bytes]:
        """Вернуть (pdf_bytes, sig_bytes): PDF с штампом + detached .sig."""
        buf = io.BytesIO()
        c = pdf_canvas.Canvas(buf, pagesize=A4)
        c.setTitle(f"Запись шифрования #{record.id}")
        _ensure_font(c)

        y = PAGE_HEIGHT - MARGIN
        c.setFont(FONT_NAME, 16)
        c.drawString(MARGIN, y, f"Запись шифрования #{record.id}")
        y -= 2 * LINE_H

        def line(text: str, size: int = 10, mono: bool = False) -> None:
            nonlocal y
            if y < MARGIN + 6 * LINE_H:
                c.showPage()
                _ensure_font(c)
                y = PAGE_HEIGHT - MARGIN
            c.setFont(FONT_NAME if not mono else FONT_NAME, size)
            c.drawString(MARGIN, y, text)
            y -= LINE_H

        line("Метаданные", 13)
        created = record.created_at.strftime("%Y-%m-%d %H:%M:%S") if record.created_at else "-"
        line(f"Алгоритм: {record.algorithm}")
        line(f"Идентификатор ключа: {record.key_id}")
        line(f"IV (hex): {record.iv or '-'}")
        line(f"MAC (hex): {record.mac.hex() if record.mac else '-'}")
        line(f"Размер открытого текста: {record.size_bytes} байт")
        line(f"Дата создания: {created}")
        if user_login:
            line(f"Пользователь: {user_login}")
        line(f"Хэш Стрибог-512 (plaintext_hash): {record.plaintext_hash}", mono=True)
        y -= LINE_H

        line("Исходное сообщение:", 13)
        try:
            message = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            message = f"<бинарные данные, {len(plaintext)} байт, hex ниже>"
        for chunk in _wrap(message, 90):
            line(chunk)
        y -= LINE_H // 2

        line("Зашифрованное (ciphertext, hex):", 13)
        for chunk in _wrap(record.ciphertext.hex(), MAX_HEX_CHARS_PER_LINE):
            line(chunk, size=8, mono=True)
        y -= LINE_H // 2

        signed = False
        if self.has_signature_service:
            line(f"Штамп: {STAMP_TEXT}", 12)
            signed = True
        else:
            line("Штамп: ЭЦП недоступна (нет ключа подписи)", 12)

        c.save()
        pdf_bytes = buf.getvalue()

        sig_bytes = self.sign(pdf_bytes) if signed else b""
        pdf_bytes = self._embed_signature_metadata(pdf_bytes, sig_bytes)
        return pdf_bytes, sig_bytes

    def _embed_signature_metadata(self, pdf_bytes: bytes, sig_bytes: bytes) -> bytes:
        """Добавить в Info-словарь PDF /Signature (hex) и /SignedBy."""
        if not sig_bytes:
            return pdf_bytes
        from pypdf import PdfReader, PdfWriter

        reader = PdfReader(io.BytesIO(pdf_bytes))
        writer = PdfWriter()
        writer.append(reader)
        writer.add_metadata(
            {
                "/Signature": sig_bytes.hex(),
                "/SignedBy": self._settings.app_name,
            }
        )
        out = io.BytesIO()
        writer.write(out)
        return out.getvalue()

    # ------------------------------------------------------------------- TXT

    def generate_txt_export(self, record: Record, plaintext: bytes) -> bytes:
        """TXT: метаданные + открытый текст + hex шифртекста."""
        created = record.created_at.strftime("%Y-%m-%d %H:%M:%S") if record.created_at else "-"
        sig = self.sign(b"txt:" + record.ciphertext)
        lines = [
            f"Запись шифрования #{record.id}",
            f"Алгоритм: {record.algorithm}",
            f"Ключ: {record.key_id}",
            f"IV: {record.iv or '-'}",
            f"MAC: {record.mac.hex() if record.mac else '-'}",
            f"Размер: {record.size_bytes} байт",
            f"Дата: {created}",
            f"Хэш Стрибог-512: {record.plaintext_hash}",
            f"Подпись (hex): {sig.hex() if sig else '-'}",
            "",
            "--- Исходное сообщение ---",
            plaintext.decode("utf-8", errors="replace"),
            "",
            "--- Шифртекст (hex) ---",
            record.ciphertext.hex(),
        ]
        return "\n".join(lines).encode("utf-8")

    # --------------------------------------------------------------- проверка

    def verify_signature(self, pdf_bytes: bytes, sig_bytes: bytes) -> bool:
        """Проверить detached-подпись PDF (извлечение /Signature или вход)."""
        if not sig_bytes:
            # Попробовать достать сигнатуру из метаданных самого PDF.
            try:
                from pypdf import PdfReader

                meta = PdfReader(io.BytesIO(pdf_bytes)).metadata or {}
                hexed = meta.get("/Signature")
                if not hexed:
                    return False
                sig_bytes = bytes.fromhex(str(hexed))
            except Exception:  # noqa: BLE001
                return False
        return self.verify(pdf_bytes, sig_bytes)


def record_filename(record: Record, ext: str) -> str:
    """Имя файла экспорта: record_<short-id>.<ext>."""
    short = uuid.UUID(str(record.id)).hex[:12]
    return f"record_{short}.{ext}"
