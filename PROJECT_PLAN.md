# PJAX VPN EXTRACTOR — Project Plan & Owner Checklist

## Identity
- Product: PJAX VPN EXTRACTOR
- Team: PJAX TECHNOLOGY
- Developer: ICEBACK MASTER TECH
- Platform: Telegram bot
- Hosting target: Render Background Worker
- Repository: https://github.com/icebackm-max/PJAX-VPN-EXTRACTOR

## Product goal
A safe configuration inspector that extracts only values present in user-authorized VPN/proxy files, explains the detected format, and reports unsupported/encrypted formats honestly.

## Required formats
- HTTP Injector: .ehi
- HTTP Custom: .hc
- NapsternetV: .npv / .npvt
- OpenVPN: .ovpn
- WireGuard: .conf
- HA Tunnel Plus: .hat
- V2Ray/V2RayNG: links and JSON exports
- Additional cloud configs: Xray, sing-box, Clash/Mihomo, and other formats as adapters are validated.

## Telegram access gate
- Updates channel: @PJAX_UPDATES — https://t.me/PJAX_UPDATES
- Community group: @PJAX_COMMUNITY — https://t.me/PJAX_COMMUNITY
- Bot must be an administrator in both chats so getChatMember can verify membership.
- The bot needs no unrelated admin privileges.
- User flow: /start → join both → “I've Joined – Verify Me” → upload config.

## What the owner must do
1. Open @BotFather in Telegram and create the bot.
2. Copy the bot token. Do not paste it in this repository or in a public chat.
3. Add the bot as an administrator in @PJAX_UPDATES and @PJAX_COMMUNITY. Keep unnecessary permissions disabled.
4. Add the token privately as Render environment variable BOT_TOKEN.
5. Connect this GitHub repository to Render and deploy as a Background Worker using render.yaml.
6. Test /start and membership verification with one account inside both chats and one account not inside them.
7. Send the developer sanitized sample files for formats to decode: ideally .ehi, .hc, .npv/.npvt and .hat. Use files you own or are authorized to inspect. Remove real credentials/private keys before sharing where possible; do not share subscription secrets.
8. For each sample, tell us the app/version that exported it and whether it has a password or device binding. Do not send passwords or HWIDs unless there is a clear, authorized need and a secure handling method is agreed.

## What the developer will do
- Maintain parser/decoder adapters and tests.
- Verify field extraction against known sample output.
- Keep secrets out of logs and normal reports.
- Improve cloud config recognition and report formatting.
- Add optional diagnostics only as a separate, consent-based feature.
- Review deployment logs and fix regressions.

## Acceptance checklist
- [ ] Bot starts and stays running on Render.
- [ ] Non-members are prompted to join both communities.
- [ ] Members of both communities pass verification.
- [ ] OpenVPN and WireGuard test fixtures parse expected fields.
- [ ] VMess/VLESS/Trojan link test fixtures parse expected fields.
- [ ] Passwords, tokens, private keys and inline key blocks do not appear in normal reports.
- [ ] ZIP inspection is bounded and never executes files.
- [ ] Proprietary formats are marked detected/unsupported until their decoder is validated.
- [ ] Render token is stored as a secret, never committed.
- [ ] Documentation and compatibility matrix match tested behavior.

## Release policy
Do not advertise a proprietary format as decoded until a verified adapter and regression tests exist. Do not call an extracted host “working” without a separate connectivity test.
