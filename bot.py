import logging
import os
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application, CallbackQueryHandler, CommandHandler, ContextTypes,
    MessageHandler, filters,
)

from pjax_extractor.engine import analyze_file

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
)
log = logging.getLogger("pjax-vpn-extractor")

# HTTPX logs full Telegram Bot API request URLs, which contain the bot token.
# Keep transport request URLs out of Render logs to prevent credential exposure.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
CHANNEL = os.getenv("REQUIRED_CHANNEL", "@PJAX_UPDATES").strip()
GROUP = os.getenv("REQUIRED_GROUP", "@PJAX_COMMUNITY").strip()
CHANNEL_URL = os.getenv("CHANNEL_JOIN_URL", "https://t.me/PJAX_UPDATES").strip()
GROUP_URL = os.getenv("GROUP_JOIN_URL", "https://t.me/PJAX_COMMUNITY").strip()
MAX_FILE_MB = max(1, int(os.getenv("MAX_FILE_MB", "20")))
MAX_FILE_BYTES = MAX_FILE_MB * 1024 * 1024

JOIN_KB = InlineKeyboardMarkup([
    [InlineKeyboardButton("📢 Join Updates Channel", url=CHANNEL_URL)],
    [InlineKeyboardButton("👥 Join Community Group", url=GROUP_URL)],
    [InlineKeyboardButton("✅ I've Joined – Verify Me", callback_data="verify_membership")],
])

WELCOME = (
    "👋 Welcome to PJAX VPN EXTRACTOR!\n\n"
    "Join our updates channel and community group, then tap "
    "“I've Joined – Verify Me” to unlock the analyzer."
)


async def is_member(bot, user_id: int, chat_id: str) -> bool:
    try:
        member = await bot.get_chat_member(chat_id=chat_id, user_id=user_id)
        status = str(member.status)
        if status in {"creator", "administrator", "member"}:
            return True
        return status == "restricted" and bool(getattr(member, "is_member", False))
    except Exception as exc:
        log.warning("Membership check failed for %s: %s", chat_id, exc)
        return False


async def allowed(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    user = update.effective_user
    if not user:
        return False
    ok_channel = await is_member(context.bot, user.id, CHANNEL)
    ok_group = await is_member(context.bot, user.id, GROUP)
    return ok_channel and ok_group


async def require_membership(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if await allowed(update, context):
        return True
    message = update.effective_message
    if message:
        await message.reply_text(
            "🔒 Please join both our channel and group, then verify your membership.",
            reply_markup=JOIN_KB,
        )
    return False


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if await require_membership(update, context):
        await update.effective_message.reply_text(
            "✅ Membership verified. Send me a supported VPN configuration file to inspect.\n\n"
            "Use /help for commands and /formats for supported formats."
        )


async def verify_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    if await allowed(update, context):
        await query.edit_message_text(
            "✅ Membership verified! Send a VPN configuration file to inspect."
        )
    else:
        await query.edit_message_text(
            "❌ I could not verify both memberships. Join both destinations and try again.",
            reply_markup=JOIN_KB,
        )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await require_membership(update, context):
        return
    await update.effective_message.reply_text(
        "/start — Start the bot\n"
        "/help — Show help\n"
        "/formats — Supported formats\n"
        "/about — About PJAX VPN EXTRACTOR\n"
        "/privacy — How uploaded files are handled"
    )


async def formats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await require_membership(update, context):
        return
    await update.effective_message.reply_text(
        "✅ Parsed: .ovpn, WireGuard .conf, VMess/VLESS/Trojan/Shadowsocks links, "
        "recognizable JSON/text, and safe ZIP text members.\n\n"
        "🧩 Detected but not yet decoded: .ehi, .hc, .npv/.npvt, .hat. "
        "These require verified format-specific decoder adapters."
    )


async def about(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await require_membership(update, context):
        return
    await update.effective_message.reply_text(
        "PJAX VPN EXTRACTOR\nPJAX TECHNOLOGY\nDeveloped by ICEBACK MASTER TECH"
    )


async def privacy(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await require_membership(update, context):
        return
    await update.effective_message.reply_text(
        "Normal reports redact passwords, tokens and private keys. "
        "Uploaded files are processed in memory for analysis and are not intentionally "
        "saved by this bot. Do not upload files you are not authorized to inspect. "
        "This starter does not test extracted servers or execute uploaded files."
    )


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await require_membership(update, context):
        return
    doc = update.effective_message.document
    if not doc:
        return
    if doc.file_size and doc.file_size > MAX_FILE_BYTES:
        await update.effective_message.reply_text(
            f"❌ File too large. Maximum allowed size is {MAX_FILE_MB} MB."
        )
        return

    name = Path(doc.file_name or "uploaded_config").name
    status = await update.effective_message.reply_text("🔎 Inspecting configuration safely…")
    try:
        tg_file = await context.bot.get_file(doc.file_id)
        data = await tg_file.download_as_bytearray()
        if len(data) > MAX_FILE_BYTES:
            await status.edit_text(f"❌ File too large. Maximum allowed size is {MAX_FILE_MB} MB.")
            return
        report = analyze_file(name, bytes(data))
        # Telegram message limit safety.
        await status.edit_text(report[:3900])
    except Exception:
        log.exception("File analysis failed")
        await status.edit_text("⚠️ I could not inspect this file. It may be unsupported or malformed.")


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await require_membership(update, context):
        return
    text = update.effective_message.text or ""
    report = analyze_file("pasted-config.txt", text.encode("utf-8"))
    await update.effective_message.reply_text(report[:3900])


async def post_init(app: Application) -> None:
    await app.bot.set_my_commands([
        ("start", "Start PJAX VPN EXTRACTOR"),
        ("help", "Show help"),
        ("formats", "Supported formats"),
        ("about", "About PJAX"),
        ("privacy", "Privacy and file handling"),
    ])


class HealthHandler(BaseHTTPRequestHandler):
    """Small HTTP endpoint required when hosted as a Render Web Service."""

    def do_GET(self) -> None:
        if self.path not in {"/", "/health"}:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return
        body = b'{"service":"PJAX VPN EXTRACTOR","status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        # Avoid noisy request logs; Render health checks need no access log.
        return


def start_health_server() -> None:
    port = int(os.getenv("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), HealthHandler)
    Thread(target=server.serve_forever, name="pjax-health", daemon=True).start()
    log.info("Health endpoint listening on port %s", port)


def main() -> None:
    if not BOT_TOKEN:
        raise RuntimeError("BOT_TOKEN is missing. Set it in the environment; never commit it.")
    start_health_server()
    app = Application.builder().token(BOT_TOKEN).post_init(post_init).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("formats", formats))
    app.add_handler(CommandHandler("about", about))
    app.add_handler(CommandHandler("privacy", privacy))
    app.add_handler(CallbackQueryHandler(verify_callback, pattern="^verify_membership$"))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    log.info("PJAX VPN EXTRACTOR polling worker starting")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
