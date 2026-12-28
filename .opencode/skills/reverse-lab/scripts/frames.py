"""Infer exact length/count relations from unlabelled local records."""

import struct
from collections import namedtuple

from images import fingerprint
from layout import (
    FORMATS,
    MAX_PREFIX,
    MAX_PREVIEW,
    MAX_SAMPLE,
    Sample,
    read_file,
    require,
    spans,
)

UNSIGNED = {kind: struct.Struct(fmt) for kind, fmt in FORMATS.items() if kind.startswith("u")}
Model = namedtuple("Model", "offset type fixed stride")


def records(paths):
    total, hashes, rows = 0, set(), []
    for i, path in enumerate(paths):
        data = read_file(path, MAX_SAMPLE)
        total += len(data)
        require(data and total <= 256 * 1024 * 1024, "Пустой файл или суммарный размер больше 256 МиБ")
        digest = fingerprint(data)
        require(digest not in hashes, f"Повтор одних и тех же данных в файле {path.name}")
        hashes.add(digest)
        rows.append(Sample(f"{i + 1}:{path.name}", data[:MAX_PREFIX], len(data), digest, {}))
    return rows


def measure(row, offset, kind):
    reader = UNSIGNED[kind]
    if offset + reader.size > len(row.prefix):
        return None
    return reader.unpack_from(row.prefix, offset)[0]


def predict(row, model):
    value = measure(row, model.offset, model.type)
    return None if value is None else model.fixed + model.stride * value


def hypotheses(train, width):
    small = min(train, key=lambda r: r.size)
    large = max(train, key=lambda r: r.size)
    delta = large.size - small.size
    for kind, reader in UNSIGNED.items():
        for offset in range(width - reader.size + 1):
            a = measure(small, offset, kind)
            b = measure(large, offset, kind)
            if b <= a or b - a > delta:
                continue
            step, remainder = divmod(delta, b - a)
            fixed = small.size - step * a
            if remainder or fixed < 0 or (fixed and fixed < offset + reader.size):
                continue
            model = Model(offset, kind, fixed, step)
            if all(predict(r, model) == r.size for r in train):
                yield model


def infer_frames(paths, controls):
    require(3 <= len(paths) <= 128 and len(paths) + len(controls) <= 128, "Нужно от 3 до 128 файлов")
    rows = records(paths + controls)
    train, check = rows[: len(paths)], rows[len(paths) :]
    sizes = {r.size for r in train}
    require(len(sizes) >= 3, "Для подбора нужны хотя бы три разные длины")
    width = min(len(row.prefix) for row in train)
    survivors, failed, total = [], [], 0
    for model in hypotheses(train, width):
        total += 1
        for row in check:
            expected = predict(row, model)
            if expected != row.size:
                if len(failed) < MAX_PREVIEW:
                    failed.append(
                        dict(model._asdict(), id=row.name, expected_size=expected, actual_size=row.size)
                    )
                break
        else:
            survivors.append(model)
    fresh = [r for r in check if r.size not in sizes]
    if not total:
        status, hint = "no_match", "Проверьте версию, сжатие, выравнивание и наличие переменного хвоста."
    elif not survivors:
        status, hint = "contradicted", "Ни одна формула не предсказала все контрольные размеры."
    elif len(survivors) > 1:
        status, hint = "ambiguous", "Нужна запись, где копии счётчика или старшие байты расходятся."
    elif total > 1:
        status, hint = (
            "narrowed",
            "Добавьте использованный контроль в подбор и отложите новый размер для проверки.",
        )
    elif not fresh:
        status, hint = "candidate", "Проверьте формулу на независимом файле другой длины."
    else:
        status, hint = (
            "verified",
            "Проверено соотношение размеров. Назначение поля требует отдельного основания.",
        )
    witnesses = {}
    for row in train:
        witnesses.setdefault(row.size, row)
    proof_rows = [witnesses[size] for size in (min(sizes), sorted(sizes)[len(sizes) // 2], max(sizes))]
    proof_rows.extend((fresh or check)[:1])
    candidates = []
    for m in survivors[:MAX_PREVIEW]:
        proof = [
            {
                "id": r.name,
                "set": "samples" if r.size in sizes and r in train else "holdout",
                "value": measure(r, m.offset, m.type),
                "actual_size": r.size,
                "expected_size": predict(r, m),
            }
            for r in proof_rows
        ]
        candidates.append(dict(m._asdict(), witnesses=proof))
    return {
        "status": status,
        "formula": "file_size = fixed + stride * value",
        "next": hint,
        "samples": [r.source() for r in train],
        "holdout": [r.source() for r in check],
        "scanned_bytes": width,
        "byte_map": spans(train, width),
        "train_matches": total,
        "remaining": len(survivors),
        "candidates": candidates,
        "counterexamples": failed,
    }
