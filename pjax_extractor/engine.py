import base64
import ipaddress
import json
import re
import zipfile
from io import BytesIO
from urllib.parse import parse_qs, unquote, urlsplit

MAX_ARCHIVE_MEMBERS = 30
MAX_MEMBER_BYTES = 1_000_000
HOST_RE = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?![\w.-])")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
SECRET_RE = re.compile(r"(?i)(password|passwd|token|secret|private[_ -]?key|psk)(\s*[:=]\s*)([^\s,;]+)")
SUPPORTED_LINKS = ("vmess://", "vless://", "trojan://", "ss://")


def _redact(text: str) -> str:
    text = SECRET_RE.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", text)
    text = re.sub(r"(?im)^\s*(PrivateKey|PresharedKey)\s*=.*$", r"\1 = [REDACTED]", text)
    text = re.sub(r"(?im)^\s*(<key>|<cert>|<ca>|<tls-auth>|<tls-crypt>).*$", "[REDACTED INLINE BLOCK]", text)
    return text


def _valid_ips(text: str) -> list[str]:
    found = []
    for raw in IP_RE.findall(text):
        try:
            ipaddress.ip_address(raw)
            if raw not in found:
                found.append(raw)
        except ValueError:
            pass
    return found[:30]


def _generic_scan(text: str) -> list[str]:
    lines = []
    hosts = list(dict.fromkeys(HOST_RE.findall(text)))[:30]
    ips = _valid_ips(text)
    ports = list(dict.fromkeys(re.findall(r"(?i)\b(?:port|remote)\s*[:=]?\s*(\d{1,5})\b", text)))[:20]
    dns = list(dict.fromkeys(re.findall(r"(?i)\b(?:dns|nameserver)\s*[:=]\s*([^\s,;]+)", text)))[:20]
    sni = list(dict.fromkeys(re.findall(r"(?i)\b(?:sni|server_name|servername)\s*[:=]\s*([^\s,;]+)", text)))[:20]
    if hosts: lines.append("Hostnames: " + ", ".join(hosts))
    if ips: lines.append("IPv4 addresses: " + ", ".join(ips))
    if ports: lines.append("Possible ports: " + ", ".join(ports))
    if dns: lines.append("DNS values: " + ", ".join(dns))
    if sni: lines.append("SNI values: " + ", ".join(sni))
    return lines


def _parse_ovpn(text: str) -> list[str]:
    out = ["Format: OpenVPN (.ovpn)"]
    remotes = re.findall(r"(?im)^\s*remote\s+(\S+)(?:\s+(\d+))?(?:\s+(\S+))?", text)
    if remotes:
        out.append("Remote endpoints:")
        out.extend(f"  • {host}" + (f":{port}" if port else "") + (f" ({proto})" if proto else "") for host, port, proto in remotes[:20])
    protos = list(dict.fromkeys(re.findall(r"(?im)^\s*(?:proto|proto-force)\s+(\S+)", text)))
    if protos: out.append("Protocol: " + ", ".join(protos))
    dns = re.findall(r"(?im)^\s*dhcp-option\s+DNS\s+(\S+)", text)
    if dns: out.append("DNS: " + ", ".join(dict.fromkeys(dns)))
    tls = [x for x in ("tls-auth", "tls-crypt", "remote-cert-tls", "verify-x509-name") if re.search(r"(?im)^\s*" + re.escape(x) + r"\b", text)]
    if tls: out.append("TLS directives: " + ", ".join(tls))
    if re.search(r"(?im)^\s*<(?:ca|cert|key|tls-auth|tls-crypt)>", text):
        out.append("Inline certificate/key material: present (contents hidden)")
    return out


def _parse_wireguard(text: str) -> list[str]:
    out = ["Format: WireGuard configuration"]
    for key in ("Address", "DNS", "Endpoint", "AllowedIPs", "PersistentKeepalive"):
        vals = re.findall(r"(?im)^\s*" + key + r"\s*=\s*(.+)$", text)
        if vals: out.append(f"{key}: " + "; ".join(v.strip() for v in vals[:10]))
    if re.search(r"(?im)^\s*PrivateKey\s*=", text): out.append("PrivateKey: [REDACTED]")
    if re.search(r"(?im)^\s*PresharedKey\s*=", text): out.append("PresharedKey: [REDACTED]")
    return out


def _parse_vmess(link: str) -> list[str]:
    raw = link[len("vmess://"):].split("#", 1)[0]
    try:
        raw += "=" * (-len(raw) % 4)
        obj = json.loads(base64.urlsafe_b64decode(raw.encode()).decode("utf-8", "replace"))
        fields = [("Address", obj.get("add")), ("Port", obj.get("port")), ("Protocol", obj.get("net")), ("TLS", obj.get("tls")), ("SNI", obj.get("sni") or obj.get("host"))]
        return ["VMess link:"] + [f"{k}: {v}" for k, v in fields if v not in (None, "")]
    except Exception:
        return ["VMess link detected; payload could not be parsed safely."]


def _parse_share_link(link: str) -> list[str]:
    scheme = link.split(":", 1)[0].lower()
    if scheme == "vmess": return _parse_vmess(link)
    try:
        p = urlsplit(link)
        host = p.hostname
        port = p.port
        out = [f"{scheme.upper()} link:"]
        if host: out.append(f"Server: {host}")
        if port: out.append(f"Port: {port}")
        if p.username: out.append("Credential/user information: [REDACTED]")
        q = parse_qs(p.query)
        for key in ("type", "security", "sni", "host", "path", "serviceName", "alpn", "fp"):
            if q.get(key): out.append(f"{key}: {', '.join(q[key])}")
        return out
    except Exception:
        return [f"{scheme.upper()} link detected; malformed or unsupported link syntax."]


def analyze_file(filename: str, data: bytes) -> str:
    name = filename.rsplit("/", 1)[-1]
    lower = name.lower()
    header = f"🧊 PJAX VPN EXTRACTOR\nFile: {name}\n"
    if lower.endswith(".zip"):
        return header + _analyze_zip(data)
    text = data.decode("utf-8", "replace")
    if lower.endswith(".ovpn") or re.search(r"(?im)^\s*remote\s+\S+\s+\d+", text):
        lines = _parse_ovpn(text)
    elif lower.endswith(".conf") and ("[Interface]" in text or "[Peer]" in text):
        lines = _parse_wireguard(text)
    elif any(s in text.lower() for s in SUPPORTED_LINKS):
        lines = []
        for line in text.splitlines():
            candidate = line.strip()
            if candidate.lower().startswith(SUPPORTED_LINKS):
                lines.extend(_parse_share_link(candidate))
    elif lower.endswith((".ehi", ".hc", ".npv", ".npvt", ".hat")):
        fmt = {".ehi":"HTTP Injector", ".hc":"HTTP Custom", ".npv":"NapsternetV", ".npvt":"NapsternetV", ".hat":"HA Tunnel Plus"}
        return header + f"Format detected: {fmt[PathSuffix(lower)]}\n\nThis format needs a verified, format-specific decoder adapter. This starter does not claim to decrypt it.\n"
    else:
        try:
            obj = json.loads(text)
            text = json.dumps(obj, ensure_ascii=False)
        except Exception:
            pass
        lines = ["General configuration scan:"] + _generic_scan(text)
    lines += _generic_scan(text)
    safe_preview = _redact(text[:1200])
    if not lines:
        lines = ["No recognized server fields were found."]
    return header + "\n".join(dict.fromkeys(lines)) + "\n\nSecurity: credentials and private keys are redacted.\n"


def PathSuffix(name: str) -> str:
    for suffix in (".npvt", ".ehi", ".hc", ".npv", ".hat"):
        if name.endswith(suffix): return suffix
    return ".unknown"


def _analyze_zip(data: bytes) -> str:
    result = ["ZIP archive detected. Archive entries are listed/inspected only; nothing is executed."]
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            members = [i for i in zf.infolist() if not i.is_dir()][:MAX_ARCHIVE_MEMBERS]
            for info in members:
                result.append(f"• {info.filename} ({info.file_size} bytes)")
                if info.file_size > MAX_MEMBER_BYTES: continue
                suffix = info.filename.lower()
                if suffix.endswith((".ovpn", ".conf", ".json", ".txt", ".yaml", ".yml")):
                    raw = zf.read(info)
                    nested = analyze_file(info.filename, raw).splitlines()[2:18]
                    result.extend("  " + line for line in nested)
    except (zipfile.BadZipFile, OSError, RuntimeError):
        result.append("Archive is invalid or could not be read.")
    return "\n".join(result[:100]) + "\n"
