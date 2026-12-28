"""Extend the vendored structural review with explicit provenance and value checks."""

import re
import stat
from collections import defaultdict
from pathlib import Path, PureWindowsPath

import review_case as base
from layout import require


def check_tree(root):
    """Reject links before legacy traversal, including Windows directory junctions."""
    stack = [root / name for name in ("scope.md", "workitems.md", "timeline.md", "evidence", "report")]
    count = total = 0
    while stack:
        path = stack.pop()
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        count += 1
        require(count <= 10000, "Слишком много файлов в кейсе")
        require(
            not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
            f"В кейсе обнаружена ссылка {path.name}",
        )
        if stat.S_ISDIR(info.st_mode):
            require(len(path.relative_to(root).parts) <= 32, "Слишком глубокая вложенность кейса")
            for child in path.iterdir():
                stack.append(child)
                require(count + len(stack) <= 10000, "Слишком много файлов в кейсе")
        else:
            require(stat.S_ISREG(info.st_mode), f"Ожидается обычный файл {path.name}")
            if path.suffix.lower() == ".md":
                total += info.st_size
                require(total <= 32 * 1024 * 1024, "Слишком большой набор Markdown в кейсе")


def read_text(path):
    return base.structural_text(path.read_text(encoding="utf-8-sig"))


def artifact(root, record, cache, issues, src):
    ref = record.get("artifact_path", "")
    expected = base.normalize_hash(record.get("content_hash", ""))
    if not expected:
        if record.get("content_hash", "").lower() == "n/a":
            base.issue(issues, "warning", "artifact.skipped", "Нет эталона SHA-256", src)
        return None
    if not ref or ref == "n/a":
        base.issue(issues, "warning", "artifact.path_missing", "Нет пути к артефакту", src)
        return None
    # Do not resolve network paths or follow path components supplied by the case.
    win = PureWindowsPath(ref)
    if win.anchor or ":" in ref or ".." in win.parts or "\x00" in ref:
        base.issue(issues, "error", "artifact.outside_case", "Ожидается относительный путь внутри кейса", src)
        return None
    path = root
    for part in Path(ref).parts:
        path = path / part
        try:
            info = path.lstat()
        except FileNotFoundError:
            base.issue(issues, "error", "artifact.missing", "Файл отсутствует", src)
            return None
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
            base.issue(issues, "error", "artifact.outside_case", "Ссылка вместо файла внутри кейса", src)
            return None
    if not path.is_file() or root not in path.resolve().parents:
        base.issue(issues, "error", "artifact.missing", "Нужен обычный файл внутри кейса", src)
        return None
    if path not in cache:
        cache[path] = base.sha256_file(path)
    if cache[path] != expected:
        base.issue(issues, "error", "artifact.hash_mismatch", "SHA-256 расходится с эталоном", src)
        return None
    anchor = re.fullmatch(re.escape(ref) + r":([1-9][0-9]{0,8})", record.get("source_ref", ""))
    excerpt = record.get("raw_excerpt", "")
    if anchor and excerpt and "\n" not in excerpt:
        if path.stat().st_size > 2 * 1024 * 1024:
            base.issue(issues, "warning", "excerpt.skipped", "Для сверки строки лимит равен 2 МиБ", src)
            return None
        try:
            lines = path.read_text(encoding="utf-8-sig").splitlines()
        except UnicodeError:
            base.issue(issues, "warning", "excerpt.skipped", "Строка требует UTF-8", src)
            return None
        number = int(anchor.group(1))
        if number > len(lines) or excerpt.strip() != lines[number - 1].strip():
            base.issue(issues, "error", "excerpt.mismatch", f"Цитата расходится со строкой {number}", src)
            return None
    return expected


def meaningful(value):
    return bool(value) and value.casefold() not in {
        "none",
        "n/a",
        "unknown",
        "-",
        "?",
        "неизвестно",
        "нет данных",
    }


def distinct_pair(support, evidence, hashes):
    """Find two different origins and digests in one pass."""
    first = other_hash = other_origin = None
    for key in support:
        origin = evidence[key].get("origin", "").strip().casefold()
        if not meaningful(origin) or origin == "false":
            continue
        if first is None:
            first, first_origin = key, origin
            continue
        if hashes[key] != hashes[first] and origin != first_origin:
            return [first, key]
        if hashes[key] != hashes[first]:
            other_hash = key
        if origin != first_origin:
            other_origin = key
        # Each differs from the first in exactly one, different dimension.
        if other_hash and other_origin:
            return [other_hash, other_origin]
    return None


def assess(key, finding, result, evidence, hashes, issues, src):
    active = result["active"]
    reasons = []

    def flag(code, detail):
        reasons.append(code)
        base.issue(issues, "error", "finding." + code, key + " — " + detail, src)

    # Independence here is a necessary condition, never proof of provenance.
    support = [k for k in active if hashes[k]]
    pair = distinct_pair(support, evidence, hashes)
    empty = {"false", "no", "нет", "pending", "ожидается", "0"}
    decision = all(
        meaningful(finding.get(k)) and finding[k].casefold() not in empty
        for k in ("human_confirm", "residual_risk")
    )
    result.update(distinct_pair=pair, human_decision=decision, problems=reasons)
    if not support:
        flag("no_current_source", "нет действующего источника с проверенными байтами")
    elif not pair and not decision:
        flag("independence", "нужны две разные группы origin и разные файлы либо решение с остаточным риском")
    builds = {evidence[k].get("build") for k in active} | {finding.get("build")}
    builds = {v for v in builds if v and meaningful(v)}
    if len(builds) > 1:
        flag("build_mismatch", "смешаны разные сборки")
    for prop in ("claim", "value"):
        observed = {k: evidence[k][prop] for k in active if meaningful(evidence[k].get(prop))}
        if meaningful(finding.get(prop)):
            observed[key] = finding[prop]
        if len(set(observed.values())) > 1:
            flag(prop + "_conflict", f"расходится {prop} у " + ", ".join(observed))
            result[prop + "_conflict"] = observed
    missing = [
        p
        for p in ("build", "claim", "value")
        if not meaningful(finding.get(p)) or any(not meaningful(evidence[k].get(p)) for k in active)
    ]
    if missing:
        result["not_compared"] = missing
        base.issue(
            issues,
            "warning",
            "finding.partial_comparison",
            key + " — неполные поля " + ", ".join(missing),
            src,
        )


def review(root, strict):
    root = root.resolve()
    require(root.is_dir(), "Каталог кейса не найден")
    check_tree(root)
    report = base.review_case(root, strict=strict, verify_hashes=False)
    issues = report["issues"]
    evidence, hashes, cache, retired = {}, {}, {}, set()
    replacements = defaultdict(set)
    for path in sorted((root / "evidence").glob("E-*.md")):
        key = path.stem
        item = dict(base.field_items(read_text(path)))
        evidence[key] = item
        hashes[key] = artifact(root, item, cache, issues, path.relative_to(root).as_posix())
        for old in base.correction_ids(item.get("supersedes", ""), [], ""):
            replacements[old].add(key)
            retired.add(old)
        status = item.get("status", "").lower()
        if status.startswith("superseded by e-"):
            replacements[key].add(item["status"][len("superseded by ") :].strip())
        if status not in {"observed", "validated"} and not status.startswith("superseded by f-"):
            retired.add(key)
    report["coverage"] = {
        "verified": sum(bool(x) for x in hashes.values()),
        "total": len(hashes),
        "unchecked_or_failed": [k for k, v in hashes.items() if not v],
    }
    report["replacements"] = {k: sorted(v) for k, v in sorted(replacements.items())}
    report["findings"] = {}
    for path in sorted((root / "report").rglob("*.md")):
        for key, body in base.report_sections(read_text(path), base.FINDING_HEADING):
            finding = dict(base.field_items(body))
            refs = base.ids_in(finding.get("evidence_ids"), base.EVIDENCE_ID)
            active = sorted(set(refs).intersection(evidence) - retired)
            result = {
                "cited": refs,
                "active": active,
                "excluded": sorted(set(refs) - set(active)),
                "declared": finding.get("status", "").lower(),
            }
            report["findings"][key] = result
            if result["declared"] != "validated":
                continue
            assess(key, finding, result, evidence, hashes, issues, path.relative_to(root).as_posix())
    errors = sum(x["level"] == "error" for x in issues)
    warnings = sum(x["level"] == "warning" for x in issues)
    report["summary"].update(errors=errors, warnings=warnings)
    report["status"] = "FAIL" if errors or (strict and warnings) else "WARN" if warnings else "PASS"
    return report
