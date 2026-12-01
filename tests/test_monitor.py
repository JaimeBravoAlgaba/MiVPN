import unittest
from backend import delta

class MonitorTests(unittest.TestCase):
    def test_increments(self):
        self.assertEqual(delta(100, 125), 25)
    def test_reset(self):
        self.assertEqual(delta(100, 2), 0)

if __name__ == "__main__":
    unittest.main()
