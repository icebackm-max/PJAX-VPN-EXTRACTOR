# PJAX VPN EXTRACTOR — Roadmap

## Stage 0 — Foundation (current first commit)
- Telegram long-polling bot and commands.
- Required channel + group membership verification.
- Safe OpenVPN and WireGuard parsing.
- VMess/VLESS/Trojan/Shadowsocks share-link parsing foundation.
- ZIP listing and bounded inspection of text members.
- Credential redaction, upload size cap, Docker and Render worker files.

## Stage 1 — Stabilize the starter
- Run unit tests and lint/type checks.
- Verify Telegram membership gate in a real test channel/group.
- Verify Render worker deployment and restart behavior.
- Add structured report output and robust malformed-file handling.
- Add a privacy-conscious retention policy; default to no persistent uploads.

## Stage 2 — Format decoder adapters
- Build a decoder adapter interface with explicit format/version detection.
- Prioritize HTTP Injector (.ehi), HTTP Custom (.hc), NapsternetV (.npv/.npvt), and HA Tunnel Plus (.hat).
- Use only legally obtained, auditable decoder implementations or official exports.
- Never bypass app authentication, HWID/device binding, passwords, or encryption protections.
- Add sanitized sample fixtures supplied by the project owner.
- Each adapter must have positive, negative, malformed, and wrong-password tests.

## Stage 3 — Cloud configuration recognition
- Parse Xray/V2Ray JSON, sing-box JSON, Clash/Mihomo YAML, OpenVPN, WireGuard and supported share links.
- Normalize host, IP, port, protocol, transport, TLS, SNI, DNS, routing and peer fields.
- Preserve provenance: show the exact source field or line for each extracted value.
- Clearly distinguish extracted values from inferred guesses; do not output guesses as facts.

## Stage 4 — Optional diagnostics
- Add a separate, opt-in endpoint connectivity test.
- Require explicit user confirmation and rate limits.
- Test only endpoints the user owns or is authorized to test.
- Report DNS resolution, TCP reachability and latency separately from config parsing.
- Never claim a provider, location, uptime or server health from an IP lookup alone.

## Stage 5 — Production readiness
- Add monitoring, rate limits, abuse controls and operational alerts.
- Add a bounded queue if processing time requires it.
- Add regression fixtures for every supported format/version.
- Publish release notes and compatibility matrix.
- Review data handling, secrets and dependency updates before public release.

## Definition of done
A format is marked “supported” only after a real decoder/parser exists, test fixtures pass, extracted fields are verified against known expected output, and secrets are redacted. “Detected” is not “decoded”; “parsed” is not “online.”
