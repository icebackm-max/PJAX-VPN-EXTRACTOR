import json,unittest
from pjax_extractor.engine import analyze_file,extract_endpoints
class Tests(unittest.TestCase):
 def test_ovpn(self):
  d=b"client\nremote vpn.example.com 1194 udp\nproto udp\ndhcp-option DNS 1.1.1.1\n";r=analyze_file("x.ovpn",d)
  self.assertIn("vpn.example.com",r);self.assertIn("1194",r);self.assertIn("OpenVPN Connect",r);self.assertEqual(extract_endpoints("x.ovpn",d)[0]["port"],1194)
 def test_wg_redacts(self):
  r=analyze_file("wg.conf",b"[Interface]\nPrivateKey = SECRETKEY\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n[Peer]\nEndpoint = wg.example.com:51820\n")
  self.assertIn("wg.example.com",r);self.assertNotIn("SECRETKEY",r);self.assertIn("51820",r)
 def test_ehi_honest(self):self.assertIn("verified decoder",analyze_file("x.ehi",b"encrypted"))
 def test_hat_encrypted_is_not_guessed(self):
  r=analyze_file("sample.hat",b"\x00\xff\x01encrypted")
  self.assertIn("HA Tunnel Plus",r);self.assertIn("No server details are guessed",r)
 def test_hat_readable_fields_are_reported(self):
  r=analyze_file("sample.hat",b"server=ssh.example.com\nport=443\nsni=cdn.example.com\n")
  self.assertIn("HA Tunnel Plus .hat",r);self.assertIn("ssh.example.com",r);self.assertIn("443",r);self.assertIn("cdn.example.com",r);self.assertEqual(extract_endpoints("sample.hat",b"server=ssh.example.com\\nport=443\\n")[0]["port"],443)
 def test_vless(self):
  r=analyze_file("x.txt",b"vless://12345678-1234-1234-1234-123456789012@edge.example.com:443?type=ws&security=tls&sni=cdn.example.com")
  self.assertIn("edge.example.com",r);self.assertIn("443",r);self.assertIn("cdn.example.com",r);self.assertNotIn("12345678-1234",r)
 def test_json(self):
  r=analyze_file("x.json",json.dumps({"outbounds":[{"server":"node.example.com","server_port":443}]}).encode())
  self.assertIn("node.example.com",r);self.assertIn("443",r)
 def test_clash(self):
  r=analyze_file("x.yaml",b"proxies:\n - name: node\n   server: edge.example.com\n   port: 8443\n")
  self.assertIn("Clash / Mihomo YAML",r);self.assertIn("edge.example.com",r)
if __name__=="__main__":unittest.main()
