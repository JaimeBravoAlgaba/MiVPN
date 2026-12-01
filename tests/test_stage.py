import importlib.util
import pathlib
import unittest

spec=importlib.util.spec_from_file_location("stage",pathlib.Path(__file__).resolve().parents[1]/"scripts/client-stage.py")
stage=importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)
KEY="A"*43+"="
CONF=f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.0.0.12/24\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {KEY}\nEndpoint = example.com:51820\nAllowedIPs = 0.0.0.0/0\n"

class StageTests(unittest.TestCase):
    def test_profile(self):
        self.assertIn("Address = 10.0.0.12/24",stage.canonical(CONF))
    def test_hooks_rejected(self):
        with self.assertRaises(ValueError):
            stage.canonical(CONF.replace("[Peer]","PostUp = touch /tmp/a\n[Peer]"))
    def test_endpoint_injection(self):
        with self.assertRaises(ValueError):
            stage.canonical(CONF.replace("example.com:51820","example.com:51820;id"))
    def test_dns_injection(self):
        with self.assertRaises(ValueError):
            stage.canonical(CONF.replace("1.1.1.1","1.1.1.1;id"))
