import subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from summary import summarise


class SummaryTest(unittest.TestCase):
    def test_finds_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(ROOT / "make_sample.py")], cwd=tmp, check=True)
            with open(Path(tmp) / "sample.pcap", "rb") as fh:
                result = summarise(fh)
        self.assertEqual(result["scans"], [("203.0.113.10", "192.0.2.5", 25)])
        self.assertEqual(result["protocols"]["TCP"], 33)


if __name__ == "__main__":
    unittest.main()
