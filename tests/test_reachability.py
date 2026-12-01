import unittest
from unittest.mock import patch, Mock
from backend import Reachability, probe_targets, ping_peer
from remote import row_status

class ReachabilityTests(unittest.TestCase):
    def setUp(self):
        self.p=Reachability()
        self.row={"key":"mobile","enabled":True,"handshake":990}
    def record(self,result,t,address="10.0.0.11"):
        self.p.record("mobile",address,result,t,t+1)
    def state(self,t,rx_age=20):
        ping,age=self.p.evidence("mobile",t)
        return row_status(self.row,False,None,now=1000,rx_age=rx_age,ping=ping,failure_age=age)["state"]
    def test_mobile_disconnect_and_recovery(self):
        self.record(True,0)
        self.record(False,5)
        self.assertEqual(self.state(6),"Conectado")
        self.record(False,10)
        self.assertEqual(self.state(11),"Sin respuesta")
        self.record(True,15)
        self.assertEqual(self.state(16),"Conectado")
    def test_never_responded_falls_back_to_passive(self):
        self.record(False,0)
        self.record(False,5)
        self.assertEqual(self.state(6),"Conectado")
    def test_new_rx_overrides_misses(self):
        self.record(True,0)
        self.record(False,5)
        self.record(False,10)
        self.assertEqual(self.state(11,rx_age=1),"Conectado")
    def test_local_error_and_expired_cache(self):
        self.record(True,0)
        self.record(False,5)
        self.record(False,10)
        self.assertEqual(self.p.evidence("mobile",30),(None,None))
        self.record(None,15)
        self.assertEqual(self.p.evidence("mobile",16),(None,None))
        self.record(False,20)
        self.assertEqual(self.p.evidence("mobile",21),(None,None))
    def test_address_change_resets_support(self):
        self.record(True,0)
        self.record(False,5,"10.0.0.12")
        self.record(False,10,"10.0.0.12")
        self.assertEqual(self.p.evidence("mobile",11),(None,None))
    def test_eligible_routes(self):
        def row(key,route,enabled=True):
            return dict(key=key,server_allowed=route,enabled=enabled)
        snapshot=dict(up=True,address="10.0.0.1/24",clients=[
            row("good","10.0.0.11/32"),row("outside","192.168.1.1/32"),
            row("network","10.0.0.0/24"),row("disabled","10.0.0.12/32",False),
            row("self","10.0.0.1/32"),row("multi","10.0.0.13/32,10.0.0.14/32"),
            row("duplicate1","10.0.0.15/32"),row("duplicate2","10.0.0.15/32")])
        self.assertEqual(probe_targets(snapshot),{"good":"10.0.0.11"})
        self.assertEqual(probe_targets(dict(snapshot,drift=True)),{})
    def test_ping_exit_codes(self):
        for rc,expected in [(0,True),(1,False),(2,None)]:
            with patch("backend.subprocess.run",return_value=Mock(returncode=rc)) as run:
                self.assertIs(ping_peer("10.0.0.11"),expected)
                self.assertIn("wg0",run.call_args.args[0])
