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
