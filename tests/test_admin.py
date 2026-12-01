import unittest
import mivpn_admin as a

K = "A" * 43 + "="
J = "B" * 43 + "="
BASE = "[Interface]\nAddress = 10.0.0.1/24\nPostUp = echo test\n\n[Peer]\nPublicKey = " + K + "\nAllowedIPs = 10.0.0.11/32\n"

class AdminTests(unittest.TestCase):
    def test_parse(self):
        i, p = a.parse(BASE)
        self.assertEqual(i["address"], "10.0.0.1/24")
        self.assertIn(K, p)
    def test_remove_preserves_interface(self):
        text = a.replace_peer(BASE, K, None)
        self.assertIn("PostUp = echo test", text)
        self.assertEqual(a.parse(text)[1], {})
    def test_add(self):
        text = a.replace_peer(BASE, J, "[Peer]\nPublicKey = " + J + "\nAllowedIPs = 10.0.0.12/32\n")
        self.assertEqual(set(a.parse(text)[1]), {K, J})
    def test_ip_collision(self):
        i, p = a.parse(BASE)
        self.assertEqual(str(a.address({}, i, p, {})), "10.0.0.12")
        with self.assertRaises(a.Error):
            a.address({"address":"10.0.0.11"}, i, p, {})
    def test_endpoint_injection(self):
        with self.assertRaises(a.Error):
            a.validate_endpoint("example.com:51820\nPostUp = test")
    def test_edit_field(self):
        _, p = a.parse(BASE)
        self.assertEqual(a.fields(a.edit_field(p[K], "AllowedIPs", "10.0.0.12/32"))["allowedips"], "10.0.0.12/32")

if __name__ == "__main__":
    unittest.main()
