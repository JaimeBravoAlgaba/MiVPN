import ipaddress
import unittest
from web_access import allowed
from remote import row_status

class AccessTests(unittest.TestCase):
    def test_allowed_sources(self):
        nets=[ipaddress.IPv4Network("192.168.1.0/24"),ipaddress.IPv4Network("10.0.0.0/24")]
        for host in ("127.0.0.1","192.168.1.136","10.0.0.11"):
            self.assertTrue(allowed(host,nets))
        for host in ("8.8.8.8","192.168.2.1","::1","invalid",None):
            self.assertFalse(allowed(host,nets))

class RowStatusTests(unittest.TestCase):
    def test_unknown_not_stopped(self):
        row={"enabled":True,"handshake":0}
        self.assertIsNone(row_status(row,True,None,now=1000)["action"])
        self.assertEqual(row_status(row,True,None,now=1000)["state"],"SSH sin verificar")
    def test_active(self):
        row={"enabled":True,"handshake":990}
        result=row_status(row,True,{"active":True},now=1000)
        self.assertEqual(result["action"],"stop")
        self.assertEqual(result["state_color"],"green-7")
    def test_stopped(self):
        row={"enabled":True,"handshake":990}
        self.assertEqual(row_status(row,True,{"active":False},now=1000)["action"],"start")
    def test_disabled(self):
        self.assertIsNone(row_status({"enabled":False},True,{"active":False},now=1000)["action"])
