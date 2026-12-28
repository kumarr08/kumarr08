import sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detect import analyse


class DetectTest(unittest.TestCase):
    def test_sample_log(self):
        found = analyse((ROOT / "sample/auth.log").read_text().splitlines())
        self.assertEqual([f["ip"] for f in found], ["203.0.113.10", "198.51.100.7"])
        self.assertEqual(found[0]["logged_in_as"], ["labuser"])
        self.assertEqual(found[1]["logged_in_as"], [])


if __name__ == "__main__":
    unittest.main()
