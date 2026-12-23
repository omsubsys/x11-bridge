"""The committed SEAM v1 wire corpus must stay in sync with the Rust codec.

The Blood codec tests (blood/protocol/corpus_tests.blood) decode and re-encode
tests/fixtures/seam_v1.bin byte for byte; this test regenerates the corpus with
the Rust generator so the two codecs cannot drift apart unnoticed.
"""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "seam_v1.bin"


class WireCorpusTests(unittest.TestCase):
    def test_fixture_matches_rust_codec(self):
        if shutil.which("cargo") is None:
            self.skipTest("cargo is not installed")
        with tempfile.TemporaryDirectory() as folder:
            generated = Path(folder) / "seam_v1.bin"
            subprocess.run(
                ["cargo", "run", "--locked", "-p", "x11-bridge-protocol",
                 "--example", "wire_corpus", "--", str(generated)],
                cwd=ROOT, check=True, capture_output=True,
            )
            self.assertEqual(generated.read_bytes(), FIXTURE.read_bytes())


if __name__ == "__main__":
    unittest.main()