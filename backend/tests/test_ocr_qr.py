"""Tests for OCR & QR extraction helper with graceful handling of image uploads."""

import io
from PIL import Image, PngImagePlugin

from app.services.ocr_qr_service import extract_from_image_bytes


def test_extract_from_png_with_metadata_fallback():
    img = Image.new("RGB", (120, 60), color=(255, 255, 255))
    meta = PngImagePlugin.PngInfo()
    meta.add_text(
        "scamshield_text",
        "Pay Rs 499 registration fee to hr.onboarding@ybl at https://infosys-careers-portal.xyz",
    )
    buf = io.BytesIO()
    img.save(buf, format="PNG", pnginfo=meta)

    extracted = extract_from_image_bytes(buf.getvalue())
    assert "hr.onboarding@ybl" in extracted["ocr_text"]
    assert isinstance(extracted["qr_payloads"], list)
    assert "ocr_available" in extracted["capabilities"]

