import ipaddress,json,re,zipfile
from io import BytesIO
from urllib.parse import urlsplit,parse_qs
HOST=re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?![\w.-])")
IP=re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
LINK=re.compile(r"(?i)(?:vmess|vless|trojan|ss)://[^\s\"'<>]+")
def uniq(xs):return list(dict.fromkeys(str(x) for x in xs if x not in (None,"")))
def valid_host(v):
 if not v:return None
 v=str(v).strip().strip("[]")
 try:return str(ipaddress.ip_address(v))
 except ValueError:return v if HOST.fullmatch(v) else None
def hp(v):
 v=str(v or "").strip().strip("\"'")
 if v.startswith("[") and "]:" in v:h,p=v[1:].split("]:",1)
 elif v.count(":")==1:h,p=v.rsplit(":",1)
 else:return valid_host(v),None
 try:p=int(p)
 except ValueError:p=None
 return valid_host(h),p if p and 1<=p<=65535 else None
def parse_link(s):
 scheme=s.split(":",1)[0].lower()
 if scheme=="vmess":
  import base64
  try:
   raw=s[8:].split("#",1)[0];raw+="="*(-len(raw)%4);o=json.loads(base64.urlsafe_b64decode(raw).decode())
   return {"kind":"VMess","host":valid_host(o.get("add")),"port":o.get("port"),"protocol":o.get("net"),"tls":o.get("tls"),"sni":o.get("sni") or o.get("host"),"credential":True}
  except Exception:return {"kind":"VMess","error":True}
 try:
  p=urlsplit(s);q=parse_qs(p.query)
  return {"kind":{"vless":"VLESS","trojan":"Trojan","ss":"Shadowsocks"}.get(scheme,scheme.upper()),"host":valid_host(p.hostname),"port":p.port,"protocol":(q.get("type") or [None])[0],"tls":(q.get("security") or [None])[0],"sni":(q.get("sni") or [None])[0],"path":(q.get("path") or [None])[0],"credential":bool(p.username or p.password)}
 except Exception:return {"kind":scheme.upper(),"error":True}
def walk(o,f):
 if isinstance(o,dict):
  for k,v in o.items():
   k=str(k).lower().replace("-","_")
   if isinstance(v,(dict,list)):walk(v,f);continue
   if v in (None,""):continue
   if k in ("server","address","add","host","hostname","endpoint"):
    h,p=hp(v);h=h or valid_host(v)
    if h:f.setdefault("hosts",[]).append(h)
    if p:f.setdefault("ports",[]).append(p)
   elif k in ("port","server_port"):f.setdefault("ports",[]).append(v)
   elif k in ("dns","nameserver","nameservers"):f.setdefault("dns",[]).extend(v if isinstance(v,list) else [v])
   elif k in ("sni","server_name","servername"):f.setdefault("sni",[]).append(v)
   elif k in ("network","net","type","protocol","security","tls","path","alpn"):f.setdefault(k,[]).append(v)
 elif isinstance(o,list):
  for x in o:walk(x,f)
def fields_for(t):
 f={"hosts":HOST.findall(t),"ips":[]}
 for x in IP.findall(t):
  try:ipaddress.ip_address(x);f["ips"].append(x)
  except ValueError:pass
 for k,p in {"ports":r"(?i)\b(?:port|server_port)\s*[:=]\s*[\"']?(\d{1,5})","dns":r"(?im)^\s*(?:dns|nameserver)\s*[:=]\s*[\"']?([^,\s#]+)","sni":r"(?im)^\s*(?:sni|server_name|servername)\s*[:=]\s*[\"']?([^,\s#]+)"}.items():f[k]=re.findall(p,t)
 return f
def extract_endpoints(filename,data):
 t=data.decode("utf-8","replace");out=[]
 def add(h,p,proto=None):
  h=valid_host(h)
  try:p=int(p)
  except (ValueError,TypeError):return
  e={"host":h,"port":p,"protocol":proto}
  if h and 1<=p<=65535 and e not in out:out.append(e)
 if filename.lower().endswith(".zip"):
  try:
   with zipfile.ZipFile(BytesIO(data)) as z:
    for i in z.infolist()[:30]:
     if not i.is_dir() and i.file_size<=1000000 and i.filename.lower().endswith((".ovpn",".conf",".json",".txt",".yaml",".yml")):out.extend(extract_endpoints(i.filename,z.read(i)))
  except Exception:pass
  return out[:5]
 for s in LINK.findall(t):
  x=parse_link(s);add(x.get("host"),x.get("port"),x.get("protocol"))
 for h,p,pr in re.findall(r"(?im)^\s*remote\s+(\S+)(?:\s+(\d+))?(?:\s+(\S+))?",t):add(h,p,pr)
 for v in re.findall(r"(?im)^\s*Endpoint\s*=\s*(\S+)",t):
  h,p=hp(v);add(h,p,"WireGuard")
 try:
  obj=json.loads(t); found={}
  def visit(x):
   if isinstance(x,dict):
    host=x.get("server") or x.get("address") or x.get("add")
    port=x.get("server_port") or x.get("port")
    if host and port:add(host,port,x.get("type"))
    for value in x.values():visit(value)
   elif isinstance(x,list):
    for value in x:visit(value)
  visit(obj)
 except Exception:pass
 # Some authorised exports may expose a readable key/value representation.
 if filename.lower().endswith(".hat") and not out:
  hosts=re.findall(r"(?im)^\\s*(?:server|host|ssh_host)\\s*[:=]\\s*[\\\"']?([^,\\s#]+)",t)
  ports=re.findall(r"(?im)^\\s*(?:port|ssh_port)\\s*[:=]\\s*[\\\"']?(\\d{1,5})",t)
  if len(hosts)==1 and len(ports)==1:add(hosts[0],ports[0],"HA Tunnel Plus (readable fields)")
 return out[:5]
def analyze_file(filename,data):
 name=filename.rsplit("/",1)[-1];low=name.lower()
 if low.endswith(".zip"):
  out=["🧊 PJAX VPN EXTRACTOR","ZIP archive: safe text entries listed; nothing is executed."]
  try:
   with zipfile.ZipFile(BytesIO(data)) as z:
    for i in [x for x in z.infolist() if not x.is_dir()][:30]:
     out.append(f"• {i.filename} ({i.file_size} bytes)")
     if i.file_size<=1000000 and i.filename.lower().endswith((".ovpn",".conf",".json",".txt",".yaml",".yml")):out.extend(analyze_file(i.filename,z.read(i)).splitlines()[2:10])
  except Exception:out.append("Invalid ZIP.")
  return "\n".join(out)
 t=data.decode("utf-8","replace")
 hat_file=low.endswith(".hat")
 if hat_file:
  # HA Tunnel Plus exports encrypted configuration files. Only inspect content
  # when it is clearly readable structured text; never guess/decrypt ciphertext.
  printable=sum(ch.isprintable() or ch in "\r\n\t" for ch in t)/max(1,len(t))
  readable_json=False
  try:
   parsed_hat=json.loads(t)
   readable_json=isinstance(parsed_hat,(dict,list))
  except Exception:pass
  explicit_fields=bool(re.search(r"(?im)^\s*(?:server|host|ssh_host|ssh_port|port|sni|server_name|payload|proxy|dns|protocol|tls|ssl|expiry|expiration)\s*[:=]",t))
  if printable<0.90 or not (readable_json or explicit_fields):
   return "🧊 PJAX VPN EXTRACTOR\nFormat detected: HA Tunnel Plus (.hat) · app version reported: 1.7.1\n\nStatus: encrypted or unsupported export.\nPJAX cannot verify or decode this file yet. No server details are guessed.\n\nNext step: provide a readable export or an authorised sample fixture so the exact v1.7.1 format can be validated."
 f=fields_for(t);links=[parse_link(s) for s in LINK.findall(t)];fmt="Unknown"
 if hat_file:fmt="HA Tunnel Plus .hat (readable fields only)"
 if low.endswith(".ovpn") or re.search(r"(?im)^\s*remote\s+\S+\s+\d+",t):
  fmt="OpenVPN"
  for h,p,pr in re.findall(r"(?im)^\s*remote\s+(\S+)(?:\s+(\d+))?(?:\s+(\S+))?",t):
   if valid_host(h):f.setdefault("hosts",[]).append(h)
   if p:f.setdefault("ports",[]).append(p)
   if pr:f.setdefault("protocol",[]).append(pr)
  f.setdefault("protocol",[]).extend(re.findall(r"(?im)^\s*proto\s+(\S+)",t));f.setdefault("dns",[]).extend(re.findall(r"(?im)^\s*dhcp-option\s+DNS\s+(\S+)",t))
 elif low.endswith(".conf") and ("[Interface]" in t or "[Peer]" in t):
  fmt="WireGuard"
  for k,outk in (("Address","address"),("DNS","dns"),("AllowedIPs","allowedips"),("PersistentKeepalive","keepalive")):f.setdefault(outk,[]).extend(re.findall(r"(?im)^\s*"+k+r"\s*=\s*(.+)$",t))
  for v in re.findall(r"(?im)^\s*Endpoint\s*=\s*(\S+)",t):
   h,p=hp(v)
   if h:f.setdefault("hosts",[]).append(h)
   if p:f.setdefault("ports",[]).append(p)
  if re.search(r"(?im)^\s*(PrivateKey|PresharedKey)\s*=",t):f["key_material"]=["present; hidden"]
 elif links:
  fmt="VMess/VLESS/Trojan/Shadowsocks share link"
  for x in links:
   for k,v in (("hosts",x.get("host")),("ports",x.get("port")),("protocol",x.get("protocol")),("tls",x.get("tls")),("sni",x.get("sni")),("path",x.get("path"))):
    if v:f.setdefault(k,[]).append(v)
 else:
  try:
   o=json.loads(t);walk(o,f);fmt="JSON VPN configuration"
   if "outbounds" in t.lower() or "inbounds" in t.lower():fmt="sing-box / Xray JSON"
  except Exception:
   if "proxies:" in t or "proxy-groups:" in t:
    fmt="Clash / Mihomo YAML"
    for h,p in re.findall(r"(?im)^\s*server\s*:\s*[\"']?([^,\s#]+).*?\n\s*port\s*:\s*(\d+)",t):f.setdefault("hosts",[]).append(h);f.setdefault("ports",[]).append(p)
   elif "outbounds:" in t or "inbounds:" in t:fmt="sing-box / Xray YAML"
   elif low.endswith((".ehi",".hc",".npv",".npvt")):
    ext=next(x for x in (".npvt",".ehi",".hc",".npv",".hat") if low.endswith(x));fmt={".ehi":"HTTP Injector",".hc":"HTTP Custom",".npv":"NapsternetV",".npvt":"NapsternetV",".hat":"HA Tunnel Plus"}[ext]
    return f"🧊 PJAX VPN EXTRACTOR\nFormat detected: {fmt}\n\nA verified decoder for this exact app/version is not installed. The file is not decrypted and no server details are invented."
 if hat_file:fmt="HA Tunnel Plus .hat (readable fields only)"
 f={k:uniq(v if isinstance(v,list) else [v]) for k,v in f.items()}
 out=["🧊 PJAX VPN EXTRACTOR",f"File/type: {name} · {fmt}"]
 eps=[f"{x['host']}:{x['port']}" for x in links if x.get("host") and x.get("port")]
 if eps:out.append("\n🔌 SERVER");out.extend("SERVER: "+x for x in uniq(eps))
 elif f.get("hosts") or f.get("ips"):
  out.append("\n🌐 HOST / SERVER");out.extend("HOST: "+x for x in f.get("hosts",[])[:20]);out.extend("IP: "+x for x in f.get("ips",[])[:20])
  if f.get("ports"):out.append("PORT: "+", ".join(f["ports"][:20]))
 else:out.append("\nNo explicit server address found in readable content.")
 labels={"protocol":"Protocol","dns":"DNS","sni":"SNI","tls":"TLS/security","address":"Interface address","allowedips":"Allowed IPs","keepalive":"Keepalive","path":"Path","key_material":"Key material","security":"Security","payload":"Payload","proxy":"Proxy","ssh_host":"SSH host","ssh_port":"SSH port"}
 for k,l in labels.items():
  if f.get(k):out.append(l+": "+", ".join(f[k][:15]))
 if any(x.get("credential") for x in links):out.append("Credentials/UUID: present (hidden)")
 imports={"OpenVPN":"OpenVPN Connect → Import Profile → File → select the .ovpn file.","WireGuard":"WireGuard → + → Import from file or archive → select the .conf file.","Clash / Mihomo YAML":"Compatible Clash/Mihomo client → Profiles → import the YAML profile.","sing-box / Xray JSON":"Compatible sing-box/Xray client → import the JSON profile.","VMess/VLESS/Trojan/Shadowsocks share link":"Compatible client such as v2rayNG or NekoBox → + → import from clipboard or scan link."}
 out.extend(["\n📲 WHERE / HOW TO IMPORT",imports.get(fmt,"Use the app that exported the configuration and choose Import profile/configuration."),"\n🩺 SERVER STATUS","Reachability: awaiting bounded TCP check." if extract_endpoints(filename,data) else "Reachability: not tested; no explicit host:port found.","Account/subscription expiry: cannot be confirmed from config contents alone.","\n🔐 Passwords, tokens, UUIDs and private keys are hidden."])
 return "\n".join(out)
