"""ScamShield Telegram Bot Client (supports /check, forwarded messages, and screenshot/QR photos)."""

from __future__ import annotations

import asyncio
import logging
import os

import httpx
from dotenv import load_dotenv
from telegram import Update
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

load_dotenv()

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("scamshield.telegram")

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
SCAMSHIELD_API_URL = os.getenv("SCAMSHIELD_API_URL", "http://127.0.0.1:8000").rstrip("/")


def format_analysis_reply(res: dict) -> str:
    level = res.get("risk_level", "LOW")
    score = res.get("risk_score", 0)
    category = res.get("predicted_category", "other")
    verdict = res.get("verdict", "")
    recommendation = res.get("recommendation", "")
    entities = res.get("extracted_entities", {})

    emoji = {"CRITICAL": "🚨", "HIGH": "⚠️", "MEDIUM": "🟡"}.get(level, "🛡️")

    entity_lines = []
    if entities.get("domains"):
        entity_lines.append(f"• Domains: `{', '.join(entities['domains'][:3])}`")
    if entities.get("upi_ids"):
        entity_lines.append(f"• UPI IDs: `{', '.join(entities['upi_ids'][:3])}`")
    if entities.get("phone_numbers"):
        entity_lines.append(f"• Phones: `{', '.join(entities['phone_numbers'][:3])}`")
    if entities.get("qr_payloads"):
        entity_lines.append(f"• QR Payloads: `{len(entities['qr_payloads'])} decoded`")
    entities_block = "\n".join(entity_lines) if entity_lines else "• General text input"

    signals_block = "\n".join(
        f"• {s['signal']}" for s in res.get("signals", [])[:5]
    ) or "• No major suspicious indicators detected."

    return (
        f"{emoji} *ScamShield Multi-Modal Risk Report*\n\n"
        f"*Risk Score:* `{score}/100` (`{level}`)\n"
        f"*Category:* `{category}`\n\n"
        f"*Extracted Entities:*\n{entities_block}\n\n"
        f"*Verdict:* {verdict}\n\n"
        f"*Signals:*\n{signals_block}\n\n"
        f"*Safety Advice:*\n{recommendation}"
    )


async def call_analyze_api(text: str) -> dict:
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(
            f"{SCAMSHIELD_API_URL}/api/v1/analyze",
            json={"message": text, "source": "telegram_bot"},
        )
        resp.raise_for_status()
        return resp.json()


async def call_image_analyze_api(image_bytes: bytes, caption: str | None) -> dict:
    async with httpx.AsyncClient(timeout=25) as client:
        files = {"file": ("screenshot.jpg", image_bytes, "image/jpeg")}
        data = {"message": caption} if caption else {}
        resp = await client.post(
            f"{SCAMSHIELD_API_URL}/api/v1/analyze/image",
            files=files,
            data=data,
        )
        resp.raise_for_status()
        return resp.json()


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        "🛡️ *Welcome to ScamShield!*\n\n"
        "Forward any suspicious WhatsApp/SMS message, job offer, UPI ID, link, "
        "or screenshot/QR image to check it instantly.\n\n"
        "Examples:\n"
        "`/check https://paytm-secure-login.xyz/verify`\n"
        "`/check hr.onboarding@ybl`\n"
        "`/check Pay Rs 499 registration fee for Infosys internship`",
        parse_mode=ParseMode.MARKDOWN,
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    await update.message.reply_text(
        "*How to use ScamShield Bot:*\n\n"
        "1. Send `/check <URL / UPI ID / phone / message>`\n"
        "2. Or forward any suspicious text directly.\n"
        "3. Or send a screenshot / UPI QR code image.\n\n"
        "⚠️ ScamShield provides awareness guidance only. Never share OTPs, PINs, or CVVs.",
        parse_mode=ParseMode.MARKDOWN,
    )


async def check_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    if not context.args:
        await update.message.reply_text(
            "Please provide input to check.\nExample: `/check https://example.com`",
            parse_mode=ParseMode.MARKDOWN,
        )
        return
    user_input = " ".join(context.args)
    try:
        result = await call_analyze_api(user_input)
        await update.message.reply_text(
            format_analysis_reply(result),
            parse_mode=ParseMode.MARKDOWN,
        )
    except httpx.HTTPError as exc:
        logger.warning("API request failed: %s", exc)
        await update.message.reply_text(
            "⚠️ Unable to reach ScamShield API right now. Please try again shortly."
        )


async def handle_text_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.message.text:
        return
    try:
        result = await call_analyze_api(update.message.text.strip())
        await update.message.reply_text(
            format_analysis_reply(result),
            parse_mode=ParseMode.MARKDOWN,
        )
    except httpx.HTTPError as exc:
        logger.warning("API request failed: %s", exc)
        await update.message.reply_text(
            "⚠️ Unable to analyze this message right now. Please try again shortly."
        )


async def handle_photo_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.message.photo:
        return
    try:
        photo = update.message.photo[-1]
        tg_file = await photo.get_file()
        image_bytes = bytes(await tg_file.download_as_bytearray())
        result = await call_image_analyze_api(image_bytes, update.message.caption)
        await update.message.reply_text(
            format_analysis_reply(result),
            parse_mode=ParseMode.MARKDOWN,
        )
    except Exception as exc:
        logger.warning("Photo analysis failed: %s", exc)
        await update.message.reply_text(
            "⚠️ Could not process this image right now. Try pasting the text or URL directly."
        )


def build_application(token: str) -> Application:
    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("check", check_command))
    app.add_handler(MessageHandler(filters.PHOTO, handle_photo_message))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text_message))
    return app


async def main() -> None:
    if not TELEGRAM_BOT_TOKEN:
        raise ValueError("TELEGRAM_BOT_TOKEN is missing. Set it in .env before running the bot.")
    app = build_application(TELEGRAM_BOT_TOKEN)
    await app.initialize()
    await app.start()
    await app.updater.start_polling()
    logger.info("ScamShield Telegram bot running (polling mode)...")
    try:
        await asyncio.Event().wait()
    finally:
        await app.updater.stop()
        await app.stop()
        await app.shutdown()


if __name__ == "__main__":
    asyncio.run(main())

