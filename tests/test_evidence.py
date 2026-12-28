"""Paired case benchmark. Both versions see the same temporary case and strict mode."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / ".opencode/skills/reverse-lab"
SCRIPTS = SKILL / "scripts"
BASELINE = SCRIPTS / "review_case.py"
ORIGINAL_SHA = "b9ae49987ea6b8632e2ce996528e1c68cfb973d3218f9f098532fa03a123835d"
sys.path.insert(0, str(SCRIPTS))
import evidence
import review_case

# Expected decision is fixed here, independently of either validator's output.
BLOCK = {
    "single": "finding.independence",
    "copied_bytes": "finding.independence",
    "shared_origin": "finding.independence",
    "different_build": "finding.build_mismatch",
    "different_claim": "finding.claim_conflict",
    "different_value": "finding.value_conflict",
    "wrong_quote": "excerpt.mismatch",
    "unchecked": "artifact.skipped",
    "withdrawn": "finding.independence",
    "old_and_current": "finding.independence",
    "missing_file": "artifact.missing",
    "changed_bytes": "artifact.hash_mismatch",
    "stale_only": "finding.superseded_evidence",
    "cycle": "evidence.supersession_cycle",
}
ALLOW = ["candidate", "two_origins", "reviewer_decision", "rechecked", "consolidated"]


def change(path, before, after):
    raw = path.read_text(encoding="utf8")
    if before not in raw:
        raise AssertionError("fixture no longer matches " + before)
    path.write_bytes(raw.replace(before, after).encode())


def make_case(root, scenario):
    if scenario not in BLOCK and scenario not in ALLOW:
        raise ValueError(scenario)
    shutil.copytree(SKILL / "example", root)
    if scenario == "candidate":
        return
    source = root / "evidence/startup.txt"
    report = root / "report/version.md"
    refs = ["E-001", "E-002"]
    if scenario in {"single", "reviewer_decision", "stale_only"}:
        refs = refs[:1]
    if scenario == "rechecked":
        refs = ["E-002", "E-003"]
    change(report, "Запущен официальный выпуск плеера 1.4.2", "В журнале и метаданных указана версия 1.4.2")
    change(report, "- confidence: low", "- confidence: high")
    change(
        report,
        "- status: candidate",
        "- status: validated\n- build: player-A\n- claim: version\n- value: 1.4.2",
    )
    change(report, "evidence_ids: [E-001]", "evidence_ids: [" + ", ".join(refs) + "]")
    if scenario == "reviewer_decision":
        change(
            report,
            "- severity: info",
            "- severity: info\n- human_confirm: reviewer-7 reviewed line 1"
            "\n- residual_risk: only one message available, source of file unknown",
        )
    for i in range(
        1, 4 if scenario == "rechecked" else 2 if scenario in {"single", "reviewer_decision"} else 3
    ):
        index = f"E-{i:03d}"
        data = source if i == 1 else root / f"evidence/meta{i}.txt"
        value = "1.4.3" if scenario == "different_value" and i == 2 else "1.4.2"
        if i != 1:
            data.write_bytes(
                source.read_bytes()
                if scenario == "copied_bytes"
                else f"reader {i} version={value}\n".encode()
            )
        fields = {
            "title": "Player version",
            "severity": "info",
            "status": "observed",
            "source_type": "log",
            "artifact_path": "evidence/" + data.name,
            "source_ref": "evidence/" + data.name + ":1",
            "content_hash": hashlib.sha256(data.read_bytes()).hexdigest(),
            "repro_command": "n/a",
            "notes": "offline",
            "raw_excerpt": data.read_text(encoding="utf8").strip(),
            "linked_workitem": "WI-001",
            "supersedes": "none",
            "origin": f"run-{i}",
            "build": "player-A",
            "claim": "version",
            "value": value,
        }
        if i == 2:
            mutation = {
                "different_build": {"build": "player-B"},
                "different_claim": {"claim": "api_version"},
                "shared_origin": {"origin": "run-1"},
                "wrong_quote": {"raw_excerpt": "version=0"},
                "unchecked": {"content_hash": "n/a"},
                "withdrawn": {"status": "false_positive"},
            }
            fields.update(mutation.get(scenario, {}))
            if scenario in ("cycle", "old_and_current", "stale_only", "rechecked"):
                fields["supersedes"] = "E-001"
            if scenario == "missing_file":
                data.unlink()
            if scenario == "changed_bytes":
                data.write_bytes(b"version changed\n")
        elif i == 1:
            if scenario == "cycle":
                fields["supersedes"] = "E-002"
            if scenario == "consolidated":
                fields["status"] = "superseded by F-001"
        text = "### " + index + "\n\n" + "".join(f"- {k}: {v}\n" for k, v in fields.items())
        (root / f"evidence/{index}.md").write_bytes(text.encode())
    if scenario == "stale_only":
        change(root / "workitems.md", "| E-001 |", "| E-001, E-002 |")


def paired_run():
    if hashlib.sha256(BASELINE.read_bytes()).hexdigest() != ORIGINAL_SHA:
        raise AssertionError("baseline validator must match 6f1baf7 byte for byte")
    results = []
    with tempfile.TemporaryDirectory(prefix="lab-pairs-") as tmp:
        for name in [*BLOCK, *ALLOW]:
            case = Path(tmp) / name
            make_case(case, name)
            before = {p: p.read_bytes() for p in case.rglob("*") if p.is_file()}
            old = review_case.review_case(case, strict=True, verify_hashes=True)
            new = evidence.review(case, strict=True)
            if before != {p: p.read_bytes() for p in case.rglob("*") if p.is_file()}:
                raise AssertionError("changed case " + name)
            results.append(
                {
                    "case": name,
                    "expected": "FAIL" if name in BLOCK else "PASS",
                    "before": old["status"],
                    "after": new["status"],
                    "codes": sorted({issue["code"] for issue in new["issues"]}),
                }
            )
    return results


def comparison_table(results):
    lines = ["case\texpected\tbefore\tafter\tcodes"]
    for row in results:
        fields = [row[k] for k in ("case", "expected", "before", "after")]
        lines.append("\t".join(fields + [",".join(row["codes"]) or "-"]))
    return "\n".join(lines) + "\n"


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "sample"

    def test_paired_regressions(self):
        table = paired_run()
        self.assertEqual(comparison_table(table), (ROOT / "docs/comparison.tsv").read_text(encoding="utf-8"))
        for row in table:
            with self.subTest(name=row["case"]):
                self.assertEqual(row["after"], row["expected"], row)
                if row["case"] in BLOCK:
                    self.assertIn(BLOCK[row["case"]], row["codes"])

    def test_no_reviewer_override_for_disagreement(self):
        make_case(self.root, "different_value")
        p = self.root / "report/version.md"
        change(
            p,
            "- value: 1.4.2",
            "- value: 1.4.2\n- human_confirm: reviewer-7\n- residual_risk: incomplete logs",
        )
        out = evidence.review(self.root, False)
        self.assertEqual(out["status"], "FAIL")
        self.assertEqual(out["findings"]["F-001"]["value_conflict"]["E-002"], "1.4.3")

    def test_no_current_source_even_with_decision(self):
        make_case(self.root, "reviewer_decision")
        change(self.root / "evidence/E-001.md", "status: observed", "status: false_positive")
        result = evidence.review(self.root, True)
        self.assertIn("finding.no_current_source", [x["code"] for x in result["issues"]])

    def test_missing_hash_is_visible_in_cli_coverage(self):
        make_case(self.root, "candidate")
        p = self.root / "evidence/E-001.md"
        change(p, "sha256:" + hashlib.sha256((p.parent / "startup.txt").read_bytes()).hexdigest(), "n/a")
        for flags, expected, code in [([], "WARN", 0), (["--strict"], "FAIL", 1)]:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-X",
                    "utf8",
                    SCRIPTS / "reverse.py",
                    "review",
                    self.root,
                    "--format",
                    "json",
                    *flags,
                ],
                capture_output=True,
                encoding="utf8",
                check=False,
            )
            self.assertEqual(proc.returncode, code, proc.stderr)
            result = json.loads(proc.stdout)
            self.assertEqual(result["status"], expected)
            self.assertEqual(result["coverage"]["unchecked_or_failed"], ["E-001"])

    def test_relative_path_bounds(self):
        make_case(self.root, "candidate")
        p = self.root / "evidence/E-001.md"
        change(p, "artifact_path: evidence/startup.txt", "artifact_path: ../outside.txt")
        out = evidence.review(self.root, False)
        self.assertEqual([x["code"] for x in out["issues"]], ["artifact.outside_case"])

    def test_partially_labelled_validated_claim(self):
        make_case(self.root, "two_origins")
        change(self.root / "evidence/E-001.md", "- value: 1.4.2", "")
        self.assertEqual(evidence.review(self.root, False)["status"], "WARN")
        self.assertEqual(evidence.review(self.root, True)["status"], "FAIL")

    def test_unknown_build_and_pending_decision_do_not_count(self):
        make_case(self.root, "reviewer_decision")
        change(self.root / "evidence/E-001.md", "- build: player-A", "- build: unknown")
        change(self.root / "report/version.md", "reviewer-7 reviewed line 1", "pending")
        result = evidence.review(self.root, True)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["findings"]["F-001"]["not_compared"], ["build"])
        self.assertFalse(result["findings"]["F-001"]["human_decision"])

    def test_independent_pair_may_exclude_first_observation(self):
        data = {"a": {"origin": "log"}, "b": {"origin": "Log"}, "c": {"origin": "metadata"}}
        pair = evidence.distinct_pair(list(data), data, {"a": "one", "b": "two", "c": "one"})
        self.assertEqual(set(pair), {"b", "c"})


if __name__ == "__main__":
    if sys.argv[1:] == ["--compare"]:
        table = paired_run()
        print(comparison_table(table), end="")
        if any(r["after"] != r["expected"] for r in table):
            raise SystemExit(1)
    else:
        unittest.main()
