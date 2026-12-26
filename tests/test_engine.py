import unittest
from pjax_extractor.engine import analyze_file

class EngineTests(unittest.TestCase):
    def test_openvpn_remote(self):
        report = analyze_file("test.ovpn", b"client\nremote vpn.example.com 1194 udp\nproto udp\n")
        self.assertIn("vpn.example.com", report)
        self.assertIn("1194", report)

    def test_wireguard_redacts_private_key(self):
        report = analyze_file("wg.conf", b"[Interface]\nPrivateKey = SECRETKEY\nAddress = 10.0.0.2/32\n[Peer]\nEndpoint = vpn.example.com:51820\n")
        self.assertIn("vpn.example.com", report)
        self.assertIn("[REDACTED]", report)
        self.assertNotIn("SECRETKEY", report)

    def test_ehi_not_claimed_decrypted(self):
        report = analyze_file("profile.ehi", b"encrypted bytes")
        self.assertIn("does not claim to decrypt", report)

    def test_vless_parses_host_port_and_hides_user(self):
        report = analyze_file("link.txt", b"vless://12345678-1234-1234-1234-123456789012@edge.example.com:443?type=ws&security=tls&sni=cdn.example.com")
        self.assertIn("edge.example.com", report)
        self.assertIn("443", report)
        self.assertIn("[REDACTED]", report)

if __name__ == "__main__": unittest.main()
