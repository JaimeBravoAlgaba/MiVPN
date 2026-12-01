import unittest
from unittest.mock import patch, MagicMock
import remote

class RemoteTests(unittest.TestCase):
    def test_invalid_user_and_host(self):
        for host,user in [("host;id","ubuntu"),("host","user;id"),("-oProxyCommand=x","ubuntu")]:
            with self.assertRaises(RuntimeError):
                remote.validate(host,user,22)
    def test_fingerprint_mismatch_precedes_authentication(self):
        t=MagicMock()
        sock=MagicMock()
        t.get_remote_server_key.return_value.asbytes.return_value=b"host-key"
        with patch.object(remote,"open_transport",return_value=(t,sock)):
            with self.assertRaises(RuntimeError):
                with remote.session("host","ubuntu",22,"SHA256:wrong","password"):
                    pass
        t.auth_password.assert_not_called()
        t.close.assert_called_once()
    def test_create_keeps_profile_on_stage_error(self):
        with patch.object(remote,"enroll"),patch.object(remote.b,"rpc",return_value={"key":"abc"}),patch.object(remote,"stage",side_effect=RuntimeError("test")):
            result=remote.create_and_setup({"name":"test"},"host","ubuntu",22,"pin","pass")
        self.assertEqual(result["key"],"abc")
        self.assertIn("warning",result)

    def test_vpn_fallback_preserves_host_pin(self):
        dest=("192.168.1.136","jaime",22,"pin")
        row={"key":"abc","managed":True,"enabled":True,"address":"10.0.0.11","server_allowed":"10.0.0.11/32"}
        with patch.object(remote.b.monitor,"snapshot",{"clients":[row]}),patch.object(remote,"call",side_effect=[OSError("VPN unavailable"),{"active":True}]) as call:
            address,result=remote.reachable("abc",dest)
        self.assertEqual(address,dest)
        self.assertEqual(result["via"],"LAN")
        self.assertEqual(call.call_args_list[0].args,("10.0.0.11","jaime",22,"pin","status","abc"))
    def test_vpn_rejects_non_host_routes(self):
        row={"key":"abc","managed":True,"enabled":True,"address":"10.0.0.11","server_allowed":"10.0.0.0/24"}
        with patch.object(remote.b.monitor,"snapshot",{"clients":[row]}):
            self.assertIsNone(remote.vpn_destination("abc",("lan","jaime",22,"pin")))
    def test_stop_over_vpn_schedules_without_claiming_stopped(self):
        dest=("lan","jaime",22,"pin")
        vpn=("10.0.0.11","jaime",22,"pin")
        with patch.object(remote,"target",return_value=dest),patch.object(remote,"reachable",return_value=(vpn,{"active":True,"via":"VPN"})),patch.object(remote,"call",return_value={"active":True,"pending":True}) as call:
            result=remote.operate("abc","stop")
        self.assertTrue(result["pending"])
        self.assertTrue(result["active"])
        call.assert_called_once_with(*vpn,"stop_deferred","abc")
