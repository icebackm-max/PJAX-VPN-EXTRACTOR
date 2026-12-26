import asyncio,hashlib,hmac,logging,os
from pathlib import Path
from aiohttp import web
from telegram import ChatMember,InlineKeyboardButton,InlineKeyboardMarkup,Update
from telegram.ext import Application,CallbackQueryHandler,CommandHandler,ContextTypes,MessageHandler,filters
from pjax_extractor.engine import analyze_file,extract_endpoints

logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s: %(message)s",level=os.getenv("LOG_LEVEL","INFO").upper())
log=logging.getLogger("pjax-vpn-extractor")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

BOT_TOKEN=os.getenv("BOT_TOKEN","").strip()
CHANNEL=os.getenv("REQUIRED_CHANNEL","@PJAX_UPDATES")
GROUP=os.getenv("REQUIRED_GROUP","@PJAX_COMMUNITY")
CHANNEL_URL=os.getenv("CHANNEL_JOIN_URL","https://t.me/PJAX_UPDATES")
GROUP_URL=os.getenv("GROUP_JOIN_URL","https://t.me/PJAX_COMMUNITY")
MAX_MB=max(1,int(os.getenv("MAX_FILE_MB","20")))
MAX_BYTES=MAX_MB*1024*1024
TIMEOUT=min(5,max(1,float(os.getenv("TCP_CHECK_TIMEOUT","3"))))
PORT=int(os.getenv("PORT","10000"))
WEBHOOK_PATH="/telegram"
WEBHOOK_SECRET=hashlib.sha256(BOT_TOKEN.encode()).hexdigest()

JOIN=InlineKeyboardMarkup([
 [InlineKeyboardButton("📢 Join Updates Channel",url=CHANNEL_URL)],
 [InlineKeyboardButton("👥 Join Community Group",url=GROUP_URL)],
 [InlineKeyboardButton("✅ I've Joined – Verify Me",callback_data="verify_membership")]
])

async def member(bot,uid,chat):
 try:
  m=await bot.get_chat_member(chat_id=chat,user_id=uid)
  return m.status in (ChatMember.OWNER,ChatMember.ADMINISTRATOR,ChatMember.MEMBER) or (m.status==ChatMember.RESTRICTED and m.is_member)
 except Exception as e:
  log.warning("Membership check failed: %s",e)
  return False

async def gate(u,c):
 x=u.effective_user
 if x and await member(c.bot,x.id,CHANNEL) and await member(c.bot,x.id,GROUP):
  return True
 if u.effective_message:
  await u.effective_message.reply_text("🔒 Join both our channel and group, then tap verify.",reply_markup=JOIN)
 return False

async def start(u,c):
 if await gate(u,c):
  await u.effective_message.reply_text("✅ Membership verified. Paste any VPN/cloud configuration or upload its file. I'll inspect it automatically—no analysis command needed.")

async def verify(u,c):
 q=u.callback_query
 await q.answer()
 if await gate(u,c):
  await q.edit_message_text("✅ Verified. Send a VPN configuration or file.")

async def helpcmd(u,c):
 if await gate(u,c):
  await u.effective_message.reply_text("Simply paste configuration text or upload a file. PJAX analyses it automatically.")

async def formats(u,c):
 if await gate(u,c):
  await u.effective_message.reply_text("Readable: OpenVPN, WireGuard, VMess/VLESS/Trojan/Shadowsocks, JSON and recognizable Clash/Mihomo or sing-box/Xray text. Proprietary EHI/HC/NPV/HAT need verified app-specific decoders.")

async def about(u,c):
 if await gate(u,c):
  await u.effective_message.reply_text("PJAX VPN EXTRACTOR · PJAX TECHNOLOGY · ICEBACK MASTER TECH")

async def privacy(u,c):
 if await gate(u,c):
  await u.effective_message.reply_text("Uploads are processed in memory. Credentials are redacted. Up to five explicit host:port endpoints can receive one short TCP connection attempt each. No port scanning or VPN login.")

async def check(h,p):
 try:
  _,w=await asyncio.wait_for(asyncio.open_connection(h,p),timeout=TIMEOUT)
  w.close()
  try: await w.wait_closed()
  except Exception: pass
  return "TCP reachable (port accepted a connection)"
 except (OSError,asyncio.TimeoutError):
  return "TCP unreachable / timed out"

async def inspect(m,name,data,status=None):
 try:
  report=analyze_file(name,data)
  eps=extract_endpoints(name,data)
  if eps:
   results=await asyncio.gather(*(check(x["host"],x["port"]) for x in eps[:5]))
   extra=["\\n🩺 REAL TCP REACHABILITY"]+[f'{x["host"]}:{x["port"]} — {r}' for x,r in zip(eps[:5],results)]
   extra.append("This is only a TCP port check, not VPN login/tunnel verification. Account expiry cannot be confirmed by this check.")
   report=report.replace("Reachability: awaiting bounded TCP check.","\\n".join(extra))
  else:
   report=report.replace("Reachability: awaiting bounded TCP check.","Reachability: not tested; no explicit host:port endpoint found.")
  chunks=[report[i:i+3900] for i in range(0,len(report),3900)] or ["No readable configuration found."]
  if status:
   await status.edit_text(chunks.pop(0))
  for chunk in chunks:
   await m.reply_text(chunk)
 except Exception:
  log.exception("Inspection failed")
  if status:
   await status.edit_text("⚠️ Could not inspect this file. It may be encrypted, unsupported or malformed.")
  else:
   await m.reply_text("⚠️ Could not inspect this configuration. It may be encrypted, unsupported or malformed.")

async def document(u,c):
 if not await gate(u,c): return
 m=u.effective_message
 d=m.document
 if not d: return
 if d.file_size and d.file_size>MAX_BYTES:
  await m.reply_text(f"❌ Maximum file size is {MAX_MB} MB.")
  return
 s=await m.reply_text("🔎 Inspecting configuration…")
 try:
  f=await c.bot.get_file(d.file_id)
  data=bytes(await f.download_as_bytearray())
  if len(data)>MAX_BYTES:
   await s.edit_text(f"❌ Maximum file size is {MAX_MB} MB.")
   return
  await inspect(m,Path(d.file_name or "config").name,data,s)
 except Exception:
  log.exception("Download failed")
  await s.edit_text("⚠️ File download failed. Please try again.")

async def textmsg(u,c):
 if await gate(u,c):
  m=u.effective_message
  t=m.text or ""
  if t.strip():
   await inspect(m,"pasted-cloud-config.txt",t.encode())

async def post_init(a):
 await a.bot.set_my_commands([
  ("start","Start bot"),("help","How to send configs"),("formats","Readable formats"),
  ("about","About PJAX"),("privacy","Privacy and checks")
 ])

async def main():
 if not BOT_TOKEN:
  raise RuntimeError("BOT_TOKEN is missing; set it in Render.")
 external_url=os.getenv("WEBHOOK_URL") or os.getenv("RENDER_EXTERNAL_URL")
 if not external_url:
  raise RuntimeError("RENDER_EXTERNAL_URL is missing; webhook mode requires the Render public URL.")
 webhook_url=external_url.rstrip("/") + WEBHOOK_PATH

 a=Application.builder().token(BOT_TOKEN).build()
 for cmd,fn in (("start",start),("help",helpcmd),("formats",formats),("about",about),("privacy",privacy)):
  a.add_handler(CommandHandler(cmd,fn))
 a.add_handler(CallbackQueryHandler(verify,pattern="^verify_membership$"))
 a.add_handler(MessageHandler(filters.Document.ALL,document))
 a.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND,textmsg))

 async def health(_request):
  return web.json_response({"service":"PJAX VPN EXTRACTOR","status":"ok"})

 async def telegram_webhook(request):
  supplied=request.headers.get("X-Telegram-Bot-Api-Secret-Token","")
  if not hmac.compare_digest(supplied,WEBHOOK_SECRET):
   raise web.HTTPUnauthorized(text="Invalid webhook secret")
  try:
   payload=await request.json()
   update=Update.de_json(payload,a.bot)
   if update:
    await a.update_queue.put(update)
   return web.Response(text="ok")
  except Exception:
   log.exception("Webhook update processing failed")
   raise web.HTTPBadRequest(text="Invalid update")

 site=web.Application(client_max_size=MAX_BYTES+1024*1024)
 site.router.add_get("/",health)
 site.router.add_get("/health",health)
 site.router.add_post(WEBHOOK_PATH,telegram_webhook)
 runner=web.AppRunner(site)
 try:
  await a.initialize()
  await post_init(a)
  await a.start()
  await runner.setup()
  server=web.TCPSite(runner,"0.0.0.0",PORT)
  await server.start()
  await a.bot.set_webhook(
   url=webhook_url,
   secret_token=WEBHOOK_SECRET,
   allowed_updates=Update.ALL_TYPES,
   drop_pending_updates=False
  )
  log.info("PJAX webhook receiver started on port %s; Telegram webhook configured.",PORT)
  await asyncio.Event().wait()
 finally:
  try:
   await a.bot.delete_webhook(drop_pending_updates=False)
  except Exception:
   log.exception("Could not clear Telegram webhook during shutdown")
  await runner.cleanup()
  if a.running:
   await a.stop()
  await a.shutdown()

if __name__=="__main__":
 asyncio.run(main())
