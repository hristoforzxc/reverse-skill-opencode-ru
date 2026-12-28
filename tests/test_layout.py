"""Exercise the released CLI on unseen labels, ambiguous encodings and negative controls."""

import copy
import gzip
import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = Path(".opencode/skills/reverse-lab")
CLI = SKILL / "scripts/reverse.py"
sys.path.insert(0, str(ROOT / SKILL / "scripts"))
import layout


class LayoutTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="записи формата ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.path, self.schema = self.root / "set.json", self.root / "fields.json"
        self.demo = json.loads((ROOT / SKILL / "examples/records.json").read_bytes())

    def fit(self, manifest):
        self.path.write_bytes(json.dumps(manifest).encode())
        return layout.infer(self.path)

    def cli(self, code, *args):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", "-X", "utf8", CLI, *args, "--format", "json"],
            cwd=self.root,
            encoding="utf8",
            capture_output=True,
            timeout=12,
            check=False,
        )
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        return json.loads(proc.stdout)

    def test_shipped_cli_end_to_end_and_no_overwrite(self):
        with zipfile.ZipFile(ROOT / "reverse-skill.zip") as release:
            release.extractall(self.root)
        examples = SKILL / "examples"
        data = examples / "records.json"
        result = self.cli(0, "infer", data, "--schema-out", self.schema)
        self.assertEqual(json.loads(self.schema.read_bytes()), result["schema"])
        self.assertEqual(
            result["schema"]["fields"],
            {
                "width": {"offset": 4, "type": "u16le", "width": 2},
                "shift": {"offset": 6, "type": "i16be", "width": 2},
            },
        )
        decoded = self.cli(0, "decode", self.schema, examples / "unseen.bin")
        self.assertEqual({k: f["value"] for k, f in decoded["fields"].items()}, {"width": 2560, "shift": 215})
        self.schema.write_bytes(b"not replaceable")
        self.cli(2, "infer", data, "--schema-out", self.schema)
        self.assertEqual(self.schema.read_bytes(), b"not replaceable")
        self.demo["holdout"][0]["values"]["shift"] = -24
        self.fit(self.demo)
        other = self.root / "no-schema.json"
        self.assertEqual(self.cli(1, "infer", self.path, "--schema-out", other)["status"], "unresolved")
        self.assertFalse(other.exists())
        self.assertFalse(list(self.root.rglob("__pycache__")))

    def test_control_never_used_for_discovery(self):
        self.demo["holdout"][0]["values"]["width"] = 1921
        result = self.fit(self.demo)
        self.assertIsNone(result["schema"])
        field = result["fields"]["width"]
        self.assertEqual((field["status"], field["train_matches"]), ("contradicted", 1))
        bad = field["counterexamples"][0]
        self.assertEqual((bad["id"], bad["expected_hex"], bad["actual_hex"]), ("d", "8107", "8007"))
        self.assertEqual(result["fields"]["shift"]["status"], "verified")

    def test_short_control_does_not_shrink_search(self):
        self.demo["holdout"][0]["hex"] = "4d54520180"
        result = self.fit(self.demo)
        self.assertEqual(result["scanned_bytes"], 9)
        self.assertEqual(result["fields"]["shift"]["counterexamples"][0]["reason"], "short")
        self.assertEqual(result["fields"]["width"]["status"], "contradicted")

    def test_invalid_duplicate_ids_and_cross_split_duplicates(self):
        bad = copy.deepcopy(self.demo)
        bad["holdout"][0]["hex"] = bad["samples"][0]["hex"]
        with self.assertRaisesRegex(ValueError, "повтор байтов"):
            self.fit(bad)
        self.demo["holdout"][0]["id"] = "a"
        with self.assertRaisesRegex(ValueError, "id"):
            self.fit(self.demo)
        self.path.write_bytes(b'{"samples": [], "samples": []}')
        with self.assertRaisesRegex(ValueError, "JSON"):
            layout.infer(self.path)

    def test_unknown_missing_non_finite_and_bad_types(self):
        for value in (False, None, "3", 2**64, float("nan"), float("inf"), 0.2):
            trial = copy.deepcopy(self.demo)
            trial["samples"][0]["values"]["width"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.fit(trial)
        self.demo["types"] = {"width": ["u16xx"]}
        with self.assertRaisesRegex(ValueError, "types"):
            self.fit(self.demo)

    def test_float_explicit_precision_rounds_once(self):
        samples = [
            {"id": str(i), "hex": struct.pack(">f", x).hex(), "values": {"v": x}}
            for i, x in enumerate((1.2, -1.75, 12.3))
        ]
        out = self.fit({"samples": samples[:2], "holdout": samples[2:], "types": {"v": ["f32le", "f32be"]}})
        self.assertEqual(out["schema"]["fields"]["v"]["type"], "f32be")
        samples[1]["values"]["v"] = 1.2000000001
        self.assertIsNone(self.fit({"samples": samples[:2], "types": {"v": ["f32be"]}})["schema"])

    def test_no_holdout_and_reused_value_do_not_verify(self):
        control = self.demo.pop("holdout")
        self.assertEqual(self.fit(self.demo)["fields"]["width"]["status"], "candidate")
        control[0].update(hex="4d5452014001ffe744", values={"shift": -25, "width": 320})
        self.demo["holdout"] = control
        self.assertEqual(self.fit(self.demo)["fields"]["width"]["status"], "candidate")

    def test_rounded_float_cannot_be_its_own_control(self):
        rows = [
            {"id": str(i), "hex": (struct.pack("<f", x) + bytes([i])).hex(), "values": {"v": x}}
            for i, x in enumerate((1.2, 10.25, 1.200000001))
        ]
        out = self.fit({"samples": rows[:2], "holdout": rows[2:], "types": {"v": ["f32le"]}})
        self.assertEqual(out["fields"]["v"]["status"], "candidate")
        self.assertIsNone(out["schema"])

    def test_gzip_mtime_without_type_or_offset_hints(self):
        rows = []
        for i, stamp in enumerate([1, 1700000000, 2415919104, 1532468790]):
            path = self.root / f"sample-{i}.gz"
            path.write_bytes(gzip.compress(f"export {i}".encode(), mtime=stamp))
            rows.append({"id": str(i), "file": path.name, "values": {"time": stamp}})
        model = self.fit({"samples": rows[:3], "holdout": rows[3:]})
        self.assertEqual(model["schema"]["fields"]["time"], {"type": "u32le", "offset": 4, "width": 4})
        self.schema.write_bytes(json.dumps(model["schema"]).encode())
        # Create the unseen file only after freezing the schema. The reference
        # reader handles this small generated fixture, never a supplied file.
        unseen = self.root / "new.gz"
        unseen.write_bytes(gzip.compress(b"new measurement", mtime=1800000000))
        predicted = layout.decode(self.schema, unseen)["fields"]["time"]["value"]
        with gzip.open(unseen, "rb") as ref:
            self.assertEqual(ref.read(), b"new measurement")
            self.assertEqual(ref.mtime, predicted)
        self.assertEqual(predicted, 1800000000)

    def test_constant_unknown_and_overlap(self):
        for r in self.demo["samples"] + self.demo["holdout"]:
            r["values"].update(copy=r["values"]["width"], fixed=123, other=r["values"]["width"] + 1)
        out = self.fit(self.demo)
        self.assertEqual(out["overlaps"], [("copy", "width")])
        self.assertIsNone(out["schema"])
        self.assertEqual(out["fields"]["fixed"]["status"], "constant")
        self.assertEqual(out["fields"]["other"]["status"], "no_match")

    def test_endian_symmetry_needs_fresh_control_after_tie_break(self):
        data = [
            {"id": str(i), "hex": f"{n:04x}", "values": {"v": n}}
            for i, n in enumerate([0x101, 0x202, 0x123, 0x456])
        ]
        spec = {"samples": data[:2], "types": {"v": ["u16le", "u16be"]}}
        field = self.fit(spec)["fields"]["v"]
        self.assertEqual(field["status"], "ambiguous")
        p = field["next"]["by_type"]
        self.assertNotEqual(p["u16le"], p["u16be"])
        spec["holdout"] = [data[2]]
        after = self.fit(spec)
        self.assertEqual(after["fields"]["v"]["status"], "narrowed")
        self.assertIsNone(after["schema"])
        spec.update(samples=data[:3], holdout=data[3:])
        self.assertEqual(self.fit(spec)["schema"]["fields"]["v"]["type"], "u16be")

    def test_duplicate_position_is_not_guessed(self):
        data = [{"id": str(n), "hex": f"{n:02x}" * 2, "values": {"n": n}} for n in (130, 145, 196)]
        out = self.fit({"samples": data[:2], "holdout": data[2:]})
        self.assertEqual(out["fields"]["n"]["remaining"], 2)
        self.assertEqual([x["offset"] for x in out["fields"]["n"]["candidates"]], [0, 1])
        self.assertNotIn("value", out["fields"]["n"]["next"])
        self.assertIsNone(out["schema"])

    def test_probe_must_contradict_shared_bytes_or_exceed_a_type(self):
        rows = [{"id": str(n), "hex": n.to_bytes(4, "little").hex(), "values": {"v": n}} for n in [2, 258]]
        report = self.fit({"samples": rows, "types": {"v": ["u16le", "u32le"]}})
        probe = report["fields"]["v"]["next"]
        # 257 has a different encoded length but the same two low bytes in both models.
        self.assertEqual(probe["value"], 65536)
        self.assertEqual(probe["by_type"], {"u16le": None, "u32le": "00000100"})
        self.assertEqual((probe["separated_pairs"], probe["total_pairs"]), (1, 1))

    def test_overlapping_copies_can_be_separated_even_with_the_same_type(self):
        probe = layout.experiment([(0, "u16le"), (1, "u16le")], {257, 514})
        a, b = bytes.fromhex(probe["by_type"]["u16le"])
        self.assertNotEqual(a, b)
        self.assertEqual(probe["separated_pairs"], 1)

    def test_witnesses_include_decisive_sign_and_range(self):
        rows = [
            {"id": str(i), "hex": f"{n:02x}", "values": {"n": n}} for i, n in enumerate([21, 23, 177, 14])
        ]
        out = self.fit({"samples": rows[:3], "holdout": rows[3:]})
        self.assertEqual(out["fields"]["n"]["status"], "verified")
        self.assertIn(177, [e["label"] for e in out["fields"]["n"]["witnesses"]])

    def test_file_paths_are_relative_to_manifest_and_sizes_can_be_inferred(self):
        rows = []
        for n in [135, 153, 175]:
            name = f"запись {n}.bin"
            (self.root / name).write_bytes(bytes([n]) + b"x" * (n - 1))
            rows.append({"id": str(n), "file": name})
        result = self.fit({"samples": rows[:2], "holdout": rows[2:]})
        self.assertEqual(result["schema"]["fields"]["file_size"]["offset"], 0)
        for name in ("../outside.bin", "/absolute.bin", "D:/test.bin", r"..\other.bin"):
            rows[0]["file"] = name
            with self.assertRaisesRegex(ValueError, "относительный"):
                self.fit({"samples": rows})

    def test_invalid_schemas_and_truncated_input(self):
        schema = self.fit(self.demo)["schema"]
        blob = self.root / "record"
        self.schema.write_bytes(json.dumps(schema).encode())
        for sample in (b"other", bytes.fromhex("4d54520133")):
            blob.write_bytes(sample)
            with self.assertRaises(ValueError):
                layout.decode(self.schema, blob)
        blob.write_bytes(bytes.fromhex("4d54520101020304"))
        for edit in ({"width": 3}, {"type": "bad"}, {"offset": 4}, {"offset": -1}, {"offset": True}):
            bad = copy.deepcopy(schema)
            bad["fields"]["shift"].update(edit)
            self.schema.write_bytes(json.dumps(bad).encode())
            with self.assertRaises(ValueError):
                layout.decode(self.schema, blob)

    def test_random_fixed_width_roundtrip_without_type_hints(self):
        rng = random.Random(45)
        for width in (1, 2, 4, 8):
            for endian in ["little", "big"] if width > 1 else ["little"]:
                for signed in (False, True):
                    n = 2 ** (8 * width - 1)
                    labels = [1, -3 if signed else n + 7, n // 2 + 1, n - 10]
                    for offset in (0, 1, 9, 33):
                        rows = [
                            {
                                "id": str(i),
                                "hex": (
                                    rng.randbytes(offset)
                                    + v.to_bytes(width, endian, signed=signed)
                                    + rng.randbytes(5)
                                ).hex(),
                                "values": {"v": v},
                            }
                            for i, v in enumerate(labels)
                        ]
                        result = self.fit({"samples": rows[:3], "holdout": rows[3:]})
                        kind = (
                            ("i" if signed else "u") + str(width * 8) + (endian[0] + "e" if width > 1 else "")
                        )
                        with self.subTest(kind=kind, offset=offset):
                            self.assertEqual(
                                result["schema"]["fields"]["v"],
                                {"type": kind, "width": width, "offset": offset},
                            )
                            raw = rng.randbytes(offset) + labels[1].to_bytes(width, endian, signed=signed)
                            self.schema.write_bytes(json.dumps(result["schema"]).encode())
                            (self.root / "new").write_bytes(raw)
                            value = layout.decode(self.schema, self.root / "new")["fields"]["v"]["value"]
                            self.assertEqual(value, labels[1])
