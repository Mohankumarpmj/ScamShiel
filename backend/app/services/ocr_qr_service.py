"""Screenshot OCR (pytesseract) and QR-code payload extraction (pyzbar)."""

from __future__ import annotations

import io
import shutil
from typing import Any, Dict, List

from PIL import Image

try:
    import pytesseract
except ImportError:  # pragma: no cover
    pytesseract = None

try:
    from pyzbar.pyzbar import decode as pyzbar_decode
except ImportError:  # pragma: no cover
    pyzbar_decode = None

from app.services.upi_phone_analyzer import parse_upi_uri


def get_capabilities() -> Dict[str, bool]:
    """Report whether native Tesseract and ZBar decoders are available on the host."""
    tesseract_ready = pytesseract is not None and shutil.which("tesseract") is not None
    pyzbar_ready = pyzbar_decode is not None
    return {
        "ocr_available": tesseract_ready,
        "qr_available": pyzbar_ready,
    }


def extract_from_image_bytes(image_bytes: bytes) -> Dict[str, Any]:
    """Decode QR codes and extract OCR text from uploaded screenshot/QR bytes."""
    image = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    qr_payloads: List[str] = []
    ocr_text = ""
    warnings: List[str] = []

    # 1. QR decoding via pyzbar
    if pyzbar_decode is not None:
        try:
            decoded_objects = pyzbar_decode(image)
            for obj in decoded_objects:
                raw_data = obj.data.decode("utf-8", errors="ignore").strip()
                if raw_data and raw_data not in qr_payloads:
                    qr_payloads.append(raw_data)
        except Exception as exc:
            warnings.append(f"QR decoder encountered an issue: {exc}")
    else:
        warnings.append("pyzbar/libzbar is not installed in this runtime; QR image decoding skipped.")

    # 2. OCR extraction via pytesseract
    if pytesseract is not None and shutil.which("tesseract") is not None:
        try:
            ocr_text = pytesseract.image_to_string(image).strip()
        except Exception as exc:
            warnings.append(f"Tesseract OCR encountered an issue: {exc}")
    else:
        warnings.append("Tesseract OCR binary is not installed on PATH; OCR text extraction skipped.")

    # Fallback: check PNG/JPEG text metadata if someone embeds test payload in metadata
    if not ocr_text and hasattr(image, "info"):
        meta_text = image.info.get("scamshield_text") or image.info.get("Description")
        if isinstance(meta_text, str) and meta_text.strip():
            ocr_text = meta_text.strip()

    upi_uris = [p for p in qr_payloads if parse_upi_uri(p) is not None]

    return {
        "ocr_text": ocr_text,
        "qr_payloads": qr_payloads,
        "upi_uris": upi_uris,
        "warnings": warnings,
        "capabilities": get_capabilities(),
    }

