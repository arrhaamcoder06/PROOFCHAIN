"""In-memory QR code PNG generation for certificate verification URLs."""

from __future__ import annotations

import io

import qrcode


def generate_qr_png(data: str, box_size: int = 8, border: int = 2) -> bytes:
    """Generate a high-contrast PNG QR code in memory and return raw bytes."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0B1120", back_color="#F8FAFC")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()
