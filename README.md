# PJAX VPN EXTRACTOR

**PJAX TECHNOLOGY · Developed by ICEBACK MASTER TECH**

Telegram bot for inspecting VPN and proxy configuration files. The first release is an inspection foundation: it parses transparent formats and safely identifies formats that need dedicated decoders.

## Current support

| Format | Current behavior |
|---|---|
| OpenVPN `.ovpn` | Parses remote endpoints, ports, protocol, DNS directives and TLS-related settings; certificate/key blocks are redacted |
| WireGuard `.conf` | Parses interface/peer addresses, endpoint, allowed IPs, DNS and keepalive; private and preshared keys are redacted |
| V2Ray/Xray links | Parses VMess, VLESS, Trojan and Shadowsocks share links where possible |
| JSON / YAML / text | Scans recognizable host, IP, port, DNS, SNI and protocol fields |
| ZIP | Lists safe archive entries and inspects supported text members; never executes archive contents |
| EHI / HC / NPV / HAT | Detects format and reports that a dedicated, verified decoder is required; does not pretend to decrypt |

A filename extension is not proof of file contents. The analyzer checks content where practical and reports uncertain results honestly.

## Run locally

1. Python 3.11+
2. `python -m venv .venv`
3. Activate the environment.
4. `pip install -r requirements.txt`
5. Copy `.env.example` to `.env` and set `BOT_TOKEN`.
6. Run `python bot.py`.

## Telegram membership gate

Set the bot as an administrator (no extra permissions required) in both:
- Channel: [@PJAX_UPDATES](https://t.me/PJAX_UPDATES)
- Group: [@PJAX_COMMUNITY](https://t.me/PJAX_COMMUNITY)

The bot checks both memberships before allowing private-chat use. Users see join buttons and **I've Joined – Verify Me**. Telegram membership checks can fail if the bot cannot inspect the destination; add it as an administrator in both places.

## Render deployment

This repository includes a Dockerfile and `render.yaml` for a **Background Worker** (Telegram long polling; no public web server required).

1. Create a Telegram bot with [@BotFather](https://t.me/BotFather).
2. Connect this repository to Render and create the Background Worker from the Blueprint.
3. Add `BOT_TOKEN` as a secret environment variable in Render.
4. Set `REQUIRED_CHANNEL=@PJAX_UPDATES`, `REQUIRED_GROUP=@PJAX_COMMUNITY`, and the two join URLs if not already populated.
5. Deploy and inspect the worker logs.

Never commit `.env`, bot tokens, VPN credentials, private keys, or real user configuration files.

## Security model

- Sensitive values are redacted in normal reports.
- WireGuard private/preshared keys and inline OpenVPN key/certificate blocks are never printed.
- The bot does not execute uploaded files or ZIP contents.
- The bot does not connect to extracted endpoints in this starter.
- A parsed endpoint is not proof that a server is online, belongs to a particular provider, or is safe.
- Upload only configurations you own or are authorized to inspect.

## Roadmap

See [ROADMAP.md](ROADMAP.md) and [PROJECT_PLAN.md](PROJECT_PLAN.md) for staged goals, acceptance checks, and tasks for the project owner.

## Tests

Run: `python -m unittest discover -s tests -v`

---
PJAX VPN EXTRACTOR · PJAX TECHNOLOGY
