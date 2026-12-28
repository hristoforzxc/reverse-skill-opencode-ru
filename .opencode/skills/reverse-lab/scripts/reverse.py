#!/usr/bin/env python3
"""Офлайн-разбор файлов, проверка гипотез о полях и сверка отчётов."""

import argparse
import json
import sys
from pathlib import Path

# Isolated mode excludes even the script directory. Only add the trusted siblings.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence
import frames
import images
import layout


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="mode", required=True)
    for mode, help_text, paths in (
        ("inspect", "Метаданные и границы областей файла", ["file"]),
        ("diff", "Границы различий в двух файлах и сравнение именованных областей", ["left", "right"]),
        ("frames", "Поиск поля длины или количества без разметки", []),
        ("infer", "Поиск числовых полей в серии размеченных записей", ["manifest"]),
        ("decode", "Чтение новой записи по фиксированной схеме", ["schema", "file"]),
        ("review", "Проверка структуры, хешей и оснований выводов", ["case"]),
    ):
        cmd = actions.add_parser(mode, help=help_text, description=help_text)
        for path in paths:
            cmd.add_argument(path, type=Path)
        cmd.add_argument("--format", choices=("markdown", "json"), default="markdown")
        if mode == "frames":
            cmd.add_argument("samples", type=Path, nargs="+")
            cmd.add_argument(
                "--holdout", type=Path, nargs="+", default=[], help="Отдельные контрольные файлы"
            )
        if mode == "review":
            cmd.add_argument("--strict", action="store_true", help="Считать предупреждения ошибкой проверки")
        if mode == "infer":
            cmd.add_argument(
                "--schema-out", type=Path, help="Создать новый JSON только для однозначной схемы"
            )
    return parser.parse_args(argv)


def run(args):
    if args.mode == "frames":
        return frames.infer_frames(args.samples, args.holdout)
    if args.mode == "inspect":
        return images.inspect_image(args.file)
    if args.mode == "diff":
        return images.compare(args.left, args.right)
    if args.mode == "decode":
        return layout.decode(args.schema, args.file)
    if args.mode == "review":
        return evidence.review(args.case, args.strict)
    result = layout.infer(args.manifest)
    if args.schema_out and result["schema"]:
        raw = (json.dumps(result["schema"], indent=2, ensure_ascii=False) + "\n").encode()
        with args.schema_out.open("xb") as dest:
            dest.write(raw)
        result["schema_file"] = str(args.schema_out)
    return result


MARKDOWN_ESCAPES = {ord(ch): "\\" + ch for ch in "<>[]|" + chr(96)}


def compact(value):
    return json.dumps(value, ensure_ascii=False).translate(MARKDOWN_ESCAPES)


def describe_images(mode, r):
    for item in [r] if mode == "inspect" else [r["a"], r["b"]]:
        yield f"- {compact(item['file'])} · {item['size']} Б · SHA-256 {item['sha256']}"
        yield "  " + compact(item["header"])
        if item.get("reason"):
            yield "  " + item["reason"]
    if mode == "diff":
        yield "\nБайты совпадают — " + ("да" if r["identical"] else "нет")
        if not r["identical"]:
            w = r["byte_window"]
            yield (
                f"Все различия лежат внутри A [{w['a'][0]}, {w['a'][1]}) и B [{w['b'][0]}, {w['b'][1]}). "
                f"Общий префикс {w['prefix']} Б, суффикс {w['suffix']} Б."
            )
        if "reason" in r:
            yield r["reason"]
            return
        yield "Поля заголовка с изменениями — " + compact(r["header_changes"])
        yield "Итоги по именам — " + compact(r.get("counts", {}))
        yield "Имя связывает строки таблиц. Для вывода о поведении нужны отдельные наблюдения."
    if r["status"] == "unknown":
        yield "Формат не распознан. Известны только размер и SHA-256 файла."
    regions = r.get("regions", [])
    for row in regions[:40]:
        if mode == "inspect":
            detail = f"offset={row['offset']}, size={row['size']}, sha256={row['sha256']}"
        else:
            detail = (
                row["status"]
                + " · "
                + " → ".join(f"{p['offset']}+{p['size']}" if p else "—" for p in [row.get("a"), row.get("b")])
            )
        yield f"- {compact(row['name'])} · {detail}"
    if len(regions) > 40:
        yield f"Показаны первые 40 из {len(regions)}. Полный перечень доступен с --format json."


def describe_fields(r):
    yield (
        f"Подбор по {len(r['samples'])} записям, контроль по {len(r['holdout'])}. "
        f"Изучено {r['scanned_bytes']} Б от начала. Смещения с нуля."
    )
    for name, field in r["fields"].items():
        yield f"\n## {name} · {field['status']}"
        if "train_matches" in field:
            yield f"Вариантов до контроля {field['train_matches']}, после {field['remaining']}."
        for candidate in field.get("candidates", []):
            yield f"- {candidate['type']} @ {candidate['offset']} ({candidate['width']} Б)"
        for witness in field.get("witnesses", []):
            yield f"- {witness['set']}/{witness['id']} · {witness['hex']} → {witness['label']}"
        for bad in field.get("counterexamples", [])[:3]:
            yield "- Контрпример · " + compact(bad)
        if "next" in field:
            hint = field["next"]
            if "value" in hint:
                yield f"Пробное значение {hint['value']} · {compact(hint['by_type'])}"
                yield f"Различимых пар гипотез {hint['separated_pairs']} из {hint['total_pairs']}."
            yield hint["action"]
    if r["overlaps"]:
        yield "Поля перекрываются · " + compact(r["overlaps"])
    if r.get("schema_file"):
        yield "\nСхема сохранена в " + compact(r["schema_file"])
    if not r["schema"]:
        yield "\nЕдиной проверенной схемы нет. Файл схемы не создан."


def describe_review(r):
    summary, coverage = r["summary"], r["coverage"]
    yield f"Проверено источников {coverage['verified']}/{coverage['total']}. Ошибок {summary['errors']}, предупреждений {summary['warnings']}."
    yield f"Выводов {summary['findings']}, путей {summary['paths']}, задач {summary['workitems']}, событий {summary['timeline_events']}."
    if coverage["unchecked_or_failed"]:
        yield "Не прошли проверку · " + compact(coverage["unchecked_or_failed"])
    if r["issues"]:
        yield "\n## Замечания"
        for issue in r["issues"][:40]:
            yield (
                f"- {issue['level']} · {issue['code']} · {compact(issue['path'])} · "
                + compact(issue["message"])
            )
    if r["findings"]:
        yield "\n## Выводы"
        for name, finding in list(r["findings"].items())[:40]:
            active = ", ".join(finding["active"]) or "нет"
            excluded = " · исключены " + ", ".join(finding["excluded"]) if finding["excluded"] else ""
            yield f"- {name} · {compact(finding['declared'])} · действующие источники — {active}{excluded}"
    if r["replacements"]:
        yield "\n## Исправления"
        for old, new in list(r["replacements"].items())[:40]:
            yield f"- {compact(old)} → {compact(new)}"
    if any(len(r[k]) > 40 for k in ("issues", "findings", "replacements")):
        yield "Показаны первые 40 записей каждого раздела. Полный перечень доступен с --format json."
    yield "\nСтатус проверки не устанавливает достоверность самого вывода."


def markdown(mode, r):
    lines = [f"# {mode} · {r['status']}", ""]
    if mode == "review":
        lines.extend(describe_review(r))
    elif mode in {"inspect", "diff"}:
        lines.extend(describe_images(mode, r))
    elif mode == "frames":
        lines.append(f"Подходящих формул до контроля {r['train_matches']}, после {r['remaining']}.")
        for item in r["candidates"]:
            lines.append(
                f"- {item['type']} @ {item['offset']} · размер = {item['fixed']} + {item['stride']} × значение"
            )
            for witness in item["witnesses"]:
                label = "Контроль" if witness["set"] == "holdout" else "Подбор"
                lines.append(
                    f"  - {label} · {compact(witness['id'])} · {witness['value']} → "
                    f"прогноз {witness['expected_size']} Б, файл {witness['actual_size']} Б"
                )
        for bad in r["counterexamples"][:3]:
            lines.append("Контрпример · " + compact(bad))
        lines.append("\n" + r["next"])
    elif mode == "decode":
        lines.append(f"SHA-256 {r['sha256']}")
        for name, field in r["fields"].items():
            lines.append(
                f"- **{name} = {field['value']}** · {field['type']} @ {field['offset']} · {field['hex']}"
            )
    else:
        lines.extend(describe_fields(r))
    return "\n".join(lines)


def main(argv=None):
    args = arguments(argv)
    try:
        result = run(args)
    except (OSError, ValueError, RuntimeError, OverflowError) as exc:
        if args.format == "json":
            print(json.dumps({"status": "error", "message": str(exc)}, ensure_ascii=False))
        else:
            print("Ошибка — " + str(exc), file=sys.stderr)
        return 2
    print(
        json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False)
        if args.format == "json"
        else markdown(args.mode, result)
    )
    if args.mode == "frames":
        return int(result["status"] != "verified")
    return int(result["status"] in {"FAIL", "unresolved", "incomplete", "unknown", "unmatched"})


if __name__ == "__main__":
    # Redirection on Windows otherwise inherits the local ANSI code page.
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.exit(main())
