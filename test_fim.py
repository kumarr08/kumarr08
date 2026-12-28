import sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fim import compare, snapshot


class FimTest(unittest.TestCase):
    def test_detects_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.txt").write_text("one")
            (d / "b.txt").write_text("two")
            before = snapshot(d)
            (d / "a.txt").write_text("changed")
            (d / "b.txt").unlink()
            (d / "c.txt").write_text("new")
            self.assertEqual(compare(before, snapshot(d)),
                             {"added": ["c.txt"], "deleted": ["b.txt"], "modified": ["a.txt"]})


if __name__ == "__main__":
    unittest.main()
