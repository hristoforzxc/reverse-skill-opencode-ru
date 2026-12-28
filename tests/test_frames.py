import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / ".opencode/skills/reverse-lab/scripts"
sys.path.insert(0, str(SCRIPTS))
import frames


class LengthTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.rng = random.Random(312)

    def samples(self, counts, width=2, order="little", extra=0):
        paths = []
        for i, n in enumerate(counts):
            p = self.root / f"{i}.bin"
            p.write_bytes(b"RV" + n.to_bytes(width, order) + self.rng.randbytes(10 - width + 4 * n + extra))
            paths.append(p)
        return paths

    def test_no_labels_needed_for_affine_relation(self):
        for order in ("little", "big"):
            for width in (1, 2, 4):
                counts = [2, 5, 8, 10] if width == 1 else [2, 258, 501, 301]
                if width == 4:
                    counts[1] = 65538
                paths = self.samples(counts, width, order)
                report = frames.infer_frames(paths[:-1], paths[-1:])
                self.assertEqual(report["status"], "verified", report)
                c = report["candidates"][0]
                self.assertEqual((c["offset"], c["stride"], c["fixed"]), (2, 4, 12))
                self.assertEqual(c["witnesses"][-1]["expected_size"], paths[-1].stat().st_size)

    def test_leading_zeroes_do_not_prove_the_full_width(self):
        for order in ("little", "big"):
            paths = self.samples([2, 258, 501, 301], 8, order)
            report = frames.infer_frames(paths[:3], paths[3:])
            self.assertEqual(report["status"], "ambiguous")
            self.assertEqual(
                {m["type"] for m in report["candidates"]}, {f"u{bits}{order[0]}e" for bits in (16, 32, 64)}
            )

    def test_actual_cli_returns_counterexample_for_broken_size(self):
        paths = self.samples([0, 330, 50, 79])
        paths[-1].write_bytes(paths[-1].read_bytes() + b"x")
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                SCRIPTS / "reverse.py",
                "frames",
                *paths[:3],
                "--holdout",
                paths[-1],
                "--format",
                "json",
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual(doc["status"], "contradicted")
        self.assertEqual(doc["counterexamples"][0]["expected_size"], 12 + 79 * 4)

    def test_no_silent_tie_break_or_control_reuse(self):
        paths = self.samples([2, 5, 8, 300, 301])
        self.assertEqual(frames.infer_frames(paths[:3], [])["status"], "ambiguous")
        self.assertEqual(frames.infer_frames(paths[:3], [paths[3]])["status"], "narrowed")
        self.assertEqual(frames.infer_frames(paths[:4], [paths[4]])["status"], "verified")
        self.assertEqual(frames.infer_frames(paths[:4], [])["status"], "candidate")
        with self.assertRaises(ValueError):
            frames.infer_frames(paths[:3], paths[:1])
        with self.assertRaises(ValueError):
            frames.infer_frames(paths[:2], paths[2:])

    def test_three_distinct_lengths_required(self):
        paths = self.samples([2, 5, 5])
        with self.assertRaisesRegex(ValueError, "разные длины"):
            frames.infer_frames(paths, [])

    def test_unlabelled_binary_stl_facet_records(self):
        # A plane at x=0. Nonzero normal X distinguishes u32le from u64le.
        face = struct.pack("<12fH", 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0)
        files = []
        for i, count in enumerate((2, 258, 65537, 301)):
            path = self.root / f"mesh-{i}.stl"
            path.write_bytes(b"repeated facet".ljust(80) + struct.pack("<I", count) + face * count)
            files.append(path)
        result = frames.infer_frames(files[:3], files[3:])
        self.assertEqual(result["status"], "verified", result)
        c = result["candidates"][0]
        self.assertEqual((c["offset"], c["type"], c["fixed"], c["stride"]), (80, "u32le", 84, 50))
        self.assertEqual(c["witnesses"][-1]["expected_size"], 15134)

    def test_packaged_counters(self):
        examples = SCRIPTS.parent / "examples/frames"
        a, b, c, d = [examples / (letter + ".bin") for letter in "abcd"]
        result = frames.infer_frames([a, b, c], [d])
        self.assertEqual(result["status"], "verified")
        field = result["candidates"][0]
        self.assertEqual(
            (field["offset"], field["type"], field["fixed"], field["stride"]), (2, "u16le", 12, 4)
        )
        self.assertEqual(field["witnesses"][-1]["expected_size"], 1216)
