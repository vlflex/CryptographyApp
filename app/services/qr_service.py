"""QR-код для otpauth:// URI (TOTP): inline data URI, без внешних CDN."""

from __future__ import annotations

import base64
import io

import qrcode
from qrcode.constants import ERROR_CORRECT_M

QR_BOX_SIZE = 8
QR_BORDER = 4


def provisioning_qr_data_uri(uri: str) -> str:
    """Собрать PNG QR-код и вернуть data URI для подстановки в <img src=...>.

    Args:
        uri: ссылка otpauth://totp/... из pyotp.provisioning_uri().

    Returns:
        Строка data:image/png;base64,... либо пустая строка при пустом URI.
    """
    if not uri:
        return ""
    qr = qrcode.QRCode(
        version=None, error_correction=ERROR_CORRECT_M, box_size=QR_BOX_SIZE, border=QR_BORDER
    )
    qr.add_data(uri)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"