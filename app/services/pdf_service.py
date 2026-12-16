"""PDF/TXT-экспорт записей со штампом ЭЦП (FR-U4, FR-U5; задачи D.3/D.4).

PDF строится ReportLab Canvas с кириллическим DejaVuSans и ``invariant=1``
(детерминированные /ID и дата) — повторная генерация той же записи даёт
байт-в-байт тот же файл, поэтому detached-подпись можно перевыпустить.

Подпись — ГОСТ 34.10-2018 (SignatureService, кривая 512 бит, r||s LE, 128 байт).
Подписываются ИТОГОВЫЕ байты PDF; метаданные со штампом проставляются ДО
подписания, иначе проверка подписи была бы невозможна (самореференс).
Штамп «Подписано электронной подписью» присутствует и в тексте документа,
и в свойствах файла (/Subject, /Keywords) — требование FR-U5.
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
from app.crypto.errors import SignatureError
from app.crypto.signature_service import SignatureService
from app.models.record import Record

logger = logging.getLogger("app.pdf")

FONT_PATH = Path(__file__).resolve().parents[1] / "static" / "fonts" / "DejaVuSans.ttf"
FONT_NAME = "DejaVuSans"
STAMP_TEXT = "Подписано электронной подписью"
PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 18 * mm
LINE_H = 12
MAX_HEX_CHARS_PER_LINE = 76
TEXT_CHARS_PER_LINE = 90

_font_ready = False


def _wrap(text: str, width: int) -> list[str]:
    """Перенос длинных строк (hex/текст) по ширине."""
    return [text[i : i + width] for i in range(0, len(text), width)] or [""]


def _ensure_font(canvas: pdf_canvas.Canvas) -> None:
    """Зарегистрировать DejaVuSans (кириллица) один раз на процесс."""
    global _font_ready
    if not _font_ready:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        pdfmetrics.registerFont(TTFont(FONT_NAME, str(FONT_PATH)))
        _font_ready = True
    canvas.setFont(FONT_NAME, 10)


class PdfService:
    """Генерация PDF/TXT и проверка ЭЦП экспортированных записей."""

    def __init__(self, settings: Settings) -> None:
        """Загрузить (или создать) ключ подписи ГОСТ 34.10-2018."""
        self._settings = settings
        self._signer = SignatureService.load_or_create(settings.signature_key_path)

    @property
    def has_signature_service(self) -> bool:
        """ЭЦП ГОСТ доступна всегда: ключ создаётся при первом обращении."""
        return True

    # ------------------------------------------------------------------- ЭЦП

    def sign(self, data: bytes) -> bytes:
        """Подписать данные по ГОСТ 34.10-2018 (r||s little-endian)."""
        return self._signer.sign(data)

    def verify(self, data: bytes, sig: bytes) -> bool:
        """Проверить подпись; некорректная длина/компоненты → False."""
        if not sig:
            return False
        try:
            return self._signer.verify(data, sig)
        except SignatureError:
            return False

    # ------------------------------------------------------------------- PDF

    def generate_record_pdf(
        self, record: Record, plaintext: bytes, user_login: str = ""
    ) -> tuple[bytes, bytes]:
        """Вернуть (pdf_bytes, sig_bytes): PDF со штампом + detached .sig."""
        buf = io.BytesIO()
        canvas = pdf_canvas.Canvas(buf, pagesize=A4, invariant=1)
        canvas.setTitle(f"Запись шифрования #{record.id}")
        canvas.setAuthor(self._settings.app_name)
        canvas.setSubject(STAMP_TEXT)
        canvas.setCreator(self._settings.app_name)
        canvas.setKeywords(f"{STAMP_TEXT}; ГОСТ 34.10-2018; Стрибог-512")
        _ensure_font(canvas)

        y = PAGE_HEIGHT - MARGIN
        canvas.setFont(FONT_NAME, 16)
        canvas.drawString(MARGIN, y, f"Запись шифрования #{record.id}")
        y -= 2 * LINE_H

        def line(text: str, size: int = 10) -> None:
            nonlocal y
            if y < MARGIN + 6 * LINE_H:
                canvas.showPage()
                _ensure_font(canvas)
                y = PAGE_HEIGHT - MARGIN
            canvas.setFont(FONT_NAME, size)
            canvas.drawString(MARGIN, y, text)
            y -= LINE_H

        created = (
            record.created_at.strftime("%Y-%m-%d %H:%M:%S") if record.created_at else "-"
        )
        line("Метаданные", 13)
        line(f"Алгоритм: {record.algorithm}")
        line(f"Идентификатор ключа: {record.key_id}")
        line(f"IV (hex): {record.iv or '-'}")
        line(f"MAC (hex): {record.mac.hex() if record.mac else '-'}")
        line(f"Размер открытого текста: {record.size_bytes} байт")
        line(f"Дата создания: {created}")
        if user_login:
            line(f"Пользователь: {user_login}")
        line("Хэш Стрибог-512 открытого текста:")
        for chunk in _wrap(record.plaintext_hash, MAX_HEX_CHARS_PER_LINE):
            line(chunk, size=8)
        y -= LINE_H // 2

        line("Исходное сообщение (до):", 13)
        try:
            message = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            message = f"<бинарные данные, {len(plaintext)} байт>"
        for chunk in _wrap(message, TEXT_CHARS_PER_LINE):
            line(chunk)
        y -= LINE_H // 2

        line("Зашифрованное (после), hex:", 13)
        for chunk in _wrap(record.ciphertext.hex(), MAX_HEX_CHARS_PER_LINE):
            line(chunk, size=8)
        y -= LINE_H // 2

        line(f"Штамп: {STAMP_TEXT}", 12)
        line("Подпись: ГОСТ 34.10-2018, кривая 512 бит, файл .sig (r||s LE)", 9)

        canvas.save()
        pdf_bytes = buf.getvalue()
        sig_bytes = self.sign(pdf_bytes)
        logger.info("PDF записи %s подписан по ГОСТ 34.10-2018", record.id)
        return pdf_bytes, sig_bytes

    # ------------------------------------------------------------------- TXT

    def generate_txt_export(self, record: Record, plaintext: bytes) -> bytes:
        """TXT: метаданные + открытый текст + hex шифртекста + подпись."""
        created = (
            record.created_at.strftime("%Y-%m-%d %H:%M:%S") if record.created_at else "-"
        )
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
            f"Штамп: {STAMP_TEXT}",
            f"Подпись (hex): {sig.hex()}",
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
        """Проверить detached-подпись загруженного PDF."""
        return self.verify(pdf_bytes, sig_bytes)


def record_filename(record: Record, ext: str) -> str:
    """Имя файла экспорта: record_<short-id>.<ext>."""
    short = uuid.UUID(str(record.id)).hex[:12]
    return f"record_{short}.{ext}"