import unittest
from backend import delta, Monitor, init
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path

class MonitorTests(unittest.TestCase):
    def test_increments(self):
        self.assertEqual(delta(100, 125), 25)
    def test_reset(self):
        self.assertEqual(delta(100, 2), 0)

    def test_rx_evidence_tracks_only_positive_incoming_deltas(self):
        def snapshot(rx,tx,enabled=True):
            return {"up":True,"clients":[{"key":"p","rx":rx,"tx":tx,"enabled":enabled}]}
        with TemporaryDirectory() as tmp, patch("backend.DB",Path(tmp)/"test.db"):
            init()
            m=Monitor()
            m.ingest(snapshot(100,50),1000,10)
            self.assertNotIn("p",m.last_rx)
            m.ingest(snapshot(100,80),1002,12)
            self.assertNotIn("p",m.last_rx)
            m.ingest(snapshot(120,80),1004,14)
            self.assertEqual(m.last_rx["p"],14)
            with patch("backend.time.monotonic",return_value=39):
                self.assertEqual(m.rx_age("p"),25)
            m.ingest(snapshot(120,90),1006,16)
            self.assertEqual(m.last_rx["p"],14)
            m.ingest(snapshot(1,2),1008,18)
            self.assertNotIn("p",m.last_rx)
            m.ingest(snapshot(2,2),1010,20)
            self.assertEqual(m.last_rx["p"],20)
            m.ingest(snapshot(2,2,False),1012,22)
            self.assertNotIn("p",m.last_rx)

if __name__ == "__main__":
    unittest.main()
