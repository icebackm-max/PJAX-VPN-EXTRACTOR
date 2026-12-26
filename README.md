# PJAX VPN EXTRACTOR

Automatic Telegram inspection: paste a VPN/cloud configuration or upload a file; analysis starts without an analysis command.

Readable parsers cover OpenVPN, WireGuard, VMess/VLESS/Trojan/Shadowsocks links, JSON, and recognizable Clash/Mihomo or sing-box/Xray text. Reports extract only present host, IP, port, DNS, SNI, protocol, TLS/security and transport fields, and give import guidance.

A bounded diagnostic attempts one TCP connection to at most five explicit host:port endpoints. TCP reachability is not proof that a VPN tunnel works, credentials are valid, or a subscription is active. Expiry cannot be inferred from config files.

EHI, HC, NPV/NPVT and HAT are proprietary formats. They are identified but not decoded without a verified adapter for the exact exporting app/version. No fabricated fields are reported.

Uploads are processed in memory; credentials and keys are redacted; files are never executed. No port scanning. Upload only configs you own or may inspect.

Render Free Web Services may sleep while inactive and do not guarantee 24/7 polling. Set BOT_TOKEN as a Render secret.

Run tests: python -m unittest discover -s tests -v
