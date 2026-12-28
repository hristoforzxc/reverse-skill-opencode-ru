"""Independent synthetic file headers plus one real package, all read as inert bytes."""

import hashlib
import io
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".opencode/skills/reverse-lab/scripts"))
import images


def pe_image(bits=64, cli=False, count=1):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    opt = 240 if bits == 64 else 224
    struct.pack_into("<4sHH12xH", data, 64, b"PE\0\0", 0x8664 if bits == 64 else 0x14C, count, opt)
    struct.pack_into("<H", data, 88, 0x20B if bits == 64 else 0x10B)
    struct.pack_into("<I", data, 88 + opt - 132, 16)
    struct.pack_into("<8sIIII12xI", data, 88 + opt, b".sample", 512, 4096, 512, 512, 0x40000040)
    if cli:
        struct.pack_into("<II", data, 88 + opt - 16, 4096, 72)
        struct.pack_into("<I4xII", data, 512, 72, 4096 + 72, 32)
        data[584:588] = b"BSJB"
    return data


def elf_image():
    data = bytearray(300)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, 1, 62, 1, 0, 0, 64, 0, 64, 0, 0, 64, 3, 1)
    names = b"\0.strtab\0.bss\0"
    struct.pack_into("<IIQQQQIIQQ", data, 128, 1, 3, 0, 0, 256, len(names), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", data, 192, 9, 8, 0, 0, 4096, 1000, 0, 0, 8, 0)
    data[256 : 256 + len(names)] = names
    return data


def zipped(items, method=zipfile.ZIP_STORED):
    out = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(out, "w", compression=method) as z:
        warnings.simplefilter("ignore", UserWarning)
        for name, value in items:
            z.writestr(name, value)
    return out.getvalue()


class ImageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "образец.dll"
        self.other = Path(tmp.name) / "other"

    def read(self, data):
        self.file.write_bytes(data)
        result = images.inspect_image(self.file)
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.file.read_bytes(), data)
        return result

    def test_mz_and_extension_never_suffice(self):
        for data in (b"MZ", b"MZ" + bytes(80), pe_image(count=0), pe_image()[:-1]):
            report = self.read(data)
            self.assertEqual(report["status"], "incomplete")
            self.assertIsNone(report["header"]["format"])
        self.assertEqual(self.read(b"some text")["status"], "unknown")

    def test_overlapping_regions_have_a_total_read_budget(self):
        data = pe_image(count=5)
        start = 88 + 240
        data[start : start + 200] = data[start : start + 40] * 5
        report = self.read(data)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("Сумма длин", report["reason"])

    def test_pe_bitness_and_cli_must_be_file_backed(self):
        for bits in (32, 64):
            data = pe_image(bits, True)
            report = self.read(data)
            self.assertEqual(report["header"]["bits"], bits)
            self.assertEqual(report["header"]["clr"], "cli_and_metadata_signature")
            self.assertEqual(report["regions"][0]["offset"], 512)
            data[584] = 0
            self.assertEqual(self.read(data)["header"]["clr"], "unconfirmed")
            struct.pack_into("<I", data, 520, 4096 + 700)
            self.assertEqual(self.read(data)["header"]["clr"], "unconfirmed")
            self.assertEqual(self.read(pe_image(bits))["header"]["clr"], "no_directory")

    def test_elf_nobits_and_big_endian_elf32(self):
        r = self.read(elf_image())
        self.assertEqual(r["header"]["arch"], "x86_64")
        bss = r["regions"][1]
        self.assertEqual(
            (bss["name"], bss["offset"], bss["sha256"], bss["virtual_size"]), (".bss", None, None, 1000)
        )
        data = (
            b"\x7fELF\x01\x02\x01"
            + bytes(9)
            + struct.pack(">HHIIIIIHHHHHH", 1, 8, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0)
        )
        r = self.read(data)
        self.assertEqual((r["header"]["byte_order"], r["header"]["arch"], r["regions"]), ("big", "mips", []))

    def test_mach_segments_and_command_limits(self):
        data = bytearray(112)
        struct.pack_into("<IIIIIIII", data, 0, 0xFEEDFACF, 0x100000C, 0, 2, 1, 72, 0, 0)
        struct.pack_into("<II16s16xQQ", data, 32, 25, 72, b"__DATA", 104, 8)
        r = self.read(data)
        self.assertEqual(r["header"]["arch"], "arm64")
        self.assertEqual(r["regions"][0]["name"], "__DATA")
        data[36] = 0
        self.assertEqual(self.read(data)["status"], "incomplete")

    def test_wasm_lengths(self):
        header = b"\0asm\x01\0\0\0"
        r = self.read(header + b"\x00\x80\x01" + bytes(128))
        self.assertEqual(r["regions"][0]["size"], 128)
        for payload in (b"\0\x80", b"\1\x80\x80\x80\x80\x80\0", b"\1\x05a"):
            self.assertEqual(self.read(header + payload)["status"], "incomplete")

    def test_zip_uses_stored_bytes_and_never_extracts(self):
        parts = [("AndroidManifest.xml", "a"), ("classes.dex", "b"), ("данные.txt", "abc" * 1000)]
        for method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
            data = zipped(parts, method)
            r = self.read(data)
            self.assertEqual(r["header"]["format"], "ZIP")
            self.assertEqual(r["header"]["markers"], ["AndroidManifest.xml", "classes.dex"])
            self.assertEqual([p["name"] for p in r["regions"]], [p[0] for p in parts])
            for entry in r["regions"]:
                pos = entry["offset"]
                self.assertEqual(entry["sha256"], hashlib.sha256(data[pos : pos + entry["size"]]).hexdigest())
        self.assertEqual(list(self.file.parent.iterdir()), [self.file])
        self.assertEqual(self.read(zipped([]))["regions"], [])
        self.assertEqual(self.read(data[:-4])["status"], "incomplete")
        self.assertEqual(self.read(data.replace(b"classes.dex", b"scrapes.dex", 1))["status"], "incomplete")

    def test_diff_tracks_moves_changes_and_ambiguous_names(self):
        self.file.write_bytes(zipped([("lost", "0"), ("moved", "12"), ("a", "3"), ("a", "4"), ("c", "ab")]))
        self.other.write_bytes(zipped([("moved", "12"), ("a", "4"), ("c", "ac"), ("new", "0")]))
        r = images.compare(self.file, self.other)
        self.assertEqual(r["counts"], {"changed": 1, "moved": 1, "added": 1, "removed": 1, "ambiguous": 1})
        self.assertFalse(r["identical"])
        self.assertEqual(images.compare(self.other, self.other)["counts"], {"same": 4})
        self.other.write_bytes(elf_image())
        self.assertEqual(images.compare(self.file, self.other)["status"], "unmatched")

    def test_uncovered_changes_keep_whole_file_identity_separate(self):
        data = pe_image()
        self.file.write_bytes(data)
        data[47] = 1
        self.other.write_bytes(data)
        r = images.compare(self.file, self.other)
        self.assertEqual(r["counts"], {"same": 1})
        self.assertFalse(r["identical"])
        self.assertFalse(r["regions"])
        self.assertEqual(r["byte_window"]["a"], [47, 48])

    def test_raw_records_show_single_bound_for_all_differences(self):
        prefix, suffix = b"a" * 70001, b"z" * 140003
        self.file.write_bytes(prefix + b"123456" + suffix)
        self.other.write_bytes(prefix + b"X2345Y" + suffix)
        out = images.compare(self.file, self.other)
        self.assertEqual(out["status"], "bytewise")
        self.assertEqual(
            out["byte_window"], {"prefix": 70001, "suffix": 140003, "a": [70001, 70007], "b": [70001, 70007]}
        )

    def test_byte_intervals_do_not_overlap_on_repeated_prefixes(self):
        for a, b, left, right in [
            (b"aaa", b"aaaa", [3, 3], [3, 4]),
            (b"abc", b"abc", [3, 3], [3, 3]),
            (b"abc", b"ac", [1, 2], [1, 1]),
            (b"abc", b"Xabc", [0, 0], [0, 1]),
        ]:
            with self.subTest(a=a, b=b):
                lookup = images.byte_window(a, b)
                self.assertEqual((lookup["a"], lookup["b"]), (left, right))
                self.assertLessEqual(lookup["prefix"] + lookup["suffix"], min(len(a), len(b)))

    def test_package_inventory_matches_zipfile(self):
        archive = ROOT / "reverse-skill.zip"
        data = images.inspect_image(archive)
        with zipfile.ZipFile(archive) as z:
            self.assertEqual([r["name"] for r in data["regions"]], z.namelist())
            for r in data["regions"]:
                self.assertEqual(r["sha256"], hashlib.sha256(z.read(r["name"])).hexdigest())
