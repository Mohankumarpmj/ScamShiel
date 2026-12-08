"""Telegram webhook endpoint validating secret header and analyzing forwarded inputs."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import enforce_rate_limit
from app.db.database import get_db
from app.services.analysis_service import run_multimodal_analysis

router = APIRouter(prefix="/telegram", tags=["Telegram Bot"])
settings = get_settings()


def format_telegram_reply(res: dict) -> str:
    level = res["risk_level"]
    emoji = {"CRITICAL": "🚨", "HIGH": "⚠️", "MEDIUM": "🟡"}.get(level, "🛡️")
    signals_txt = "\n".join(
        f"• {s['signal']}" for s in res["signals"][:5]
    ) or "• No major suspicious indicators detected."
    entities = res.get("extracted_entities", {})
    entity_lines = []
    if entities.get("domains"):
        entity_lines.append(f"Domains: {', '.join(entities['domains'][:3])}")
    if entities.get("upi_ids"):
        entity_lines.append(f"UPI IDs: {', '.join(entities['upi_ids'][:3])}")
    if entities.get("phone_numbers"):
        entity_lines.append(f"Phones: {', '.join(entities['phone_numbers'][:3])}")
    entity_summary = "\n".join(entity_lines) if entity_lines else "Text / general input"

    return (
        f"{emoji} *ScamShield Risk Report*\n\n"
        f"*Risk Score:* `{res['risk_score']}/100` (`{level}`)\n"
        f"*Category:* `{res['predicted_category']}`\n"
        f"*Entities:* {entity_summary}\n\n"
        f"*Verdict:* {res['verdict']}\n\n"
        f"*Signals:*\n{signals_txt}\n\n"
        f"*Safety Advice:*\n{res['recommendation']}"
    )


@router.post(
    "/webhook",
    dependencies=[Depends(enforce_rate_limit("telegram_webhook", "120/minute"))],
)
async def telegram_webhook(request: Request, db: Session = Depends(get_db)):
    secret_header = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if settings.TELEGRAM_WEBHOOK_SECRET and secret_header != settings.TELEGRAM_WEBHOOK_SECRET:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Telegram webhook secret.",
        )

    update_data = await request.json()
    message = update_data.get("message") or update_data.get("edited_message") or {}
    text = (message.get("text") or message.get("caption") or "").strip()

    if not text:
        return {"status": "ignored", "reply_text": None}

    if text.startswith("/start"):
        return {
            "status": "ok",
            "reply_text": (
                "🛡️ Welcome to *ScamShield*!\n"
                "Send `/check <url | upi_id | phone | message>` or forward any suspicious WhatsApp/SMS text."
            ),
        }

    if text.startswith("/help"):
        return {
            "status": "ok",
            "reply_text": (
                "*ScamShield Bot Help:*\n"
                "• `/check https://suspicious-site.xyz`\n"
                "• `/check hr@ybl`\n"
                "• Forward any job offer or payment request message."
            ),
        }

    if text.startswith("/check"):
        text = text[len("/check"):].strip()

    if not text:
        return {
            "status": "ok",
            "reply_text": "Please provide a URL, UPI ID, phone number, or message after `/check`.",
        }

    res = run_multimodal_analysis(db, message=text, source="telegram_webhook")
    return {
        "status": "ok",
        "risk_score": res["risk_score"],
        "risk_level": res["risk_level"],
        "reply_text": format_telegram_reply(res),
    }

