"""Fit fixed-offset fields on labelled records. Controls never enter the search."""

import hashlib
import json
import math
import re
import struct
from collections import defaultdict
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

MAX_PREFIX = 4096
MAX_JSON = 2 * 1024 * 1024
MAX_SAMPLE = 16 * 1024 * 1024
MAX_PREVIEW = 12
FORMATS = {"u8": "<B", "i8": "<b"}
for endian, sign in (("le", "<"), ("be", ">")):
    for kind, code in zip(("u16", "i16", "u32", "i32", "u64", "i64", "f32", "f64"), "HhIiQqfd"):
        FORMATS[kind + endian] = sign + code
INTEGERS = [kind for kind in FORMATS if not kind.startswith("f")]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Повтор ключа JSON {key!r}")
        result[key] = value
    return result


def read_file(path, limit):
    require(path.is_file(), f"Нет обычного файла {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"{path.name} больше {limit} байт")
    return data


def document(path):
    raw = read_file(path, MAX_JSON)
    value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_keys)
    require(isinstance(value, dict), "Ожидается JSON-объект")
    return value


def unhex(value):
    require(isinstance(value, str), "Ожидается строка hex")
    return bytes.fromhex(value)


def valid_name(name):
    return isinstance(name, str) and re.fullmatch(r"[\w.-]{1,64}", name) is not None


def pack(kind, value):
    if not kind.startswith("f") and type(value) is not int:
        return None
    try:
        return struct.pack(FORMATS[kind], value)
    except (struct.error, OverflowError):
        return None


@dataclass
class Sample:
    name: str
    prefix: bytes
    size: int
    sha256: str
    values: dict

    def source(self):
        return {"id": self.name, "size": self.size, "sha256": self.sha256}


def read_samples(spec, base):
    require(
        set(spec) <= {"samples", "holdout", "types", "prefix_bytes", "magic_hex"},
        "Неизвестное поле в описании выборки",
    )
    train, check = spec.get("samples"), spec.get("holdout", [])
    require(
        isinstance(train, list)
        and len(train) >= 2
        and isinstance(check, list)
        and len(train) + len(check) <= 128,
        "Нужно от 2 до 128 образцов, минимум два в samples",
    )
    limit = spec.get("prefix_bytes", 256)
    require(type(limit) is int and 1 <= limit <= MAX_PREFIX, "prefix_bytes вне 1..4096")
    magic = unhex(spec.get("magic_hex", ""))
    require(len(magic) <= limit, "Сигнатура выходит за пределы префикса")
    seen, hashes, rows = set(), set(), []
    total = 0
    for item in train + check:
        require(
            isinstance(item, dict) and set(item) <= {"id", "file", "hex", "values"},
            "Неизвестные поля образца",
        )
        name, values = item.get("id"), item.get("values", {})
        require(valid_name(name) and name not in seen, "Отсутствует, некорректен или повторён id образца")
        require(
            isinstance(values, dict) and len(values) <= 32 and all(map(valid_name, values)),
            f"{name} — проверьте имена полей values (до 32)",
        )
        require(
            all(
                type(v) is int and -(2**63) <= v < 2**64 or type(v) is float and math.isfinite(v)
                for v in values.values()
            ),
            f"{name} — нужны конечные числа в диапазоне выбранного типа",
        )
        require(("hex" in item) ^ ("file" in item), f"{name} — укажите одно из hex и file")
        if "hex" in item:
            raw = unhex(item["hex"])
        else:
            ref = item["file"]
            require(
                isinstance(ref, str)
                and ref
                and not Path(ref).anchor
                and ":" not in ref
                and not ref.startswith(("/", "\\"))
                and ".." not in re.split(r"[/\\]", ref),
                f"{name} — нужен относительный путь внутри каталога выборки",
            )
            path = (base / ref).resolve()
            require(base in path.parents, f"{name} — файл за пределами каталога выборки")
            raw = read_file(path, MAX_SAMPLE)
        total += len(raw)
        require(
            raw and total <= 256 * 1024 * 1024, f"{name} — пустой образец или превышен общий лимит 256 МиБ"
        )
        require(raw.startswith(magic), f"{name} — не совпала заданная сигнатура")
        sha = hashlib.sha256(raw).hexdigest()
        require(sha not in hashes, f"{name} — повтор байтов образца, включая возможную утечку в holdout")
        if rows:
            require(values.keys() == rows[0].values.keys(), f"{name} — набор полей values различается")
        seen.add(name)
        hashes.add(sha)
        rows.append(Sample(name, raw[:limit], len(raw), sha, values))
    if not rows[0].values:
        for row in rows:
            row.values["file_size"] = row.size
    types = spec.get("types", {})
    require(isinstance(types, dict) and types.keys() <= rows[0].values.keys(), "Неизвестное поле в types")
    for field in rows[0].values:
        if any(isinstance(r.values[field], float) for r in rows):
            require(
                field in types
                and isinstance(types[field], list)
                and any(t in ("f32le", "f32be", "f64le", "f64be") for t in types[field]),
                f"{field} — для дробных меток укажите вещественные типы в types",
            )
    for field, kinds in types.items():
        require(
            isinstance(kinds, list)
            and kinds
            and all(isinstance(t, str) and t in FORMATS for t in kinds)
            and len(set(kinds)) == len(kinds),
            f"{field} — проверьте типы и повторы в types",
        )
    return rows[: len(train)], rows[len(train) :], types, magic


def spans(samples, width):
    """Half-open ranges of constant and changing bytes. Never export raw constants."""
    ranges = []
    for i in range(width):
        variable = any(row.prefix[i] != samples[0].prefix[i] for row in samples[1:])
        if ranges and ranges[-1]["variable"] == variable:
            ranges[-1]["end"] += 1
        else:
            ranges.append({"start": i, "end": i + 1, "variable": variable})
    return {"total": len(ranges), "ranges": ranges[:64]}


def search(samples, field, kinds, width, start):
    # Compare encoded labels byte-for-byte, including the specified IEEE rounding.
    for kind in kinds:
        labels = [pack(kind, row.values[field]) for row in samples]
        if None in labels or len(set(labels)) < 2:
            continue
        offset = samples[0].prefix.find(labels[0], start, width)
        while offset != -1:
            if all(row.prefix.startswith(label, offset) for row, label in zip(samples[1:], labels[1:])):
                yield offset, kind
            offset = samples[0].prefix.find(labels[0], offset + 1, width)


def location(key):
    return {"offset": key[0], "type": key[1], "width": struct.calcsize(FORMATS[key[1]])}


def mismatch(key, controls, field):
    offset, kind = key
    size = struct.calcsize(FORMATS[kind])
    for row in controls:
        expected = pack(kind, row.values[field])
        actual = row.prefix[offset : offset + size]
        if expected != actual:
            return dict(
                location(key),
                id=row.name,
                label=row.values[field],
                actual_hex=actual.hex(),
                expected_hex=expected.hex() if expected is not None else None,
                reason="range" if expected is None else "short" if len(actual) < size else "bytes",
            )
    return None


def incompatible(a, b):
    """Only simultaneous, contradictory predictions at the same byte separate two encodings."""
    pos, data = a
    other, raw = b
    if data is None or raw is None:
        return (data is None) != (raw is None)
    start, end = max(pos, other), min(pos + len(data), other + len(raw))
    return start < end and data[start - pos : end - pos] != raw[start - other : end - other]


def experiment(keys, values):
    """Prefer a legal probe that distinguishes many pairs, accounting for actual offsets."""
    kinds = sorted({kind for _, kind in keys})
    if len(keys) > 128:
        return {
            "action": "Слишком много совпадений. Добавьте запись с изменённым полем и прежними соседними значениями."
        }
    best, score = None, (0, 0)
    for n in (257, 258, 128, 255, 256, 32768, 65536, 2**31, 2**32, -1, -129, 1, 0, 2**63):
        if n in values:
            continue
        predictions = {kind: pack(kind, n) for kind in kinds}
        predicted = [(offset, predictions[kind]) for offset, kind in keys]
        separated = sum(incompatible(a, b) for a, b in combinations(predicted, 2))
        rank = (separated, sum(raw is not None for _, raw in predicted))
        if separated and rank > score:
            score = rank
            best = {
                "value": n,
                "separated_pairs": separated,
                "total_pairs": len(keys) * (len(keys) - 1) // 2,
                "by_type": {t: b.hex() if b is not None else None for t, b in predictions.items()},
                "action": "Если значение допустимо, получите один новый пример. null означает выход за диапазон типа.",
            }
    return best or {
        "action": "Поменяйте только это поле, удерживая соседние значения постоянными. Сверьте копии по смещениям."
    }


def fit(train, check, name, kinds, width, start):
    values = {r.values[name] for r in train}
    if len(values) < 2:
        return {"status": "constant", "next": {"action": "Измените значение в обучающей выборке."}}
    keys = list(search(train, name, kinds, width, start))
    survivors, failed = [], []
    for key in keys:
        error = mismatch(key, check, name)
        if error is None:
            survivors.append(key)
        elif len(failed) < MAX_PREVIEW:
            failed.append(error)
    # A new decimal label that rounds to a training value adds no new evidence.
    fresh = []
    if len(survivors) == 1:
        kind = survivors[0][1]
        encoded = {pack(kind, value) for value in values}
        fresh = [
            row.name
            for row in check
            if row.values[name] not in values and pack(kind, row.values[name]) not in encoded
        ]
    result = {
        "tested_types": kinds,
        "train_matches": len(keys),
        "remaining": len(survivors),
        "candidates": [location(k) for k in survivors[:MAX_PREVIEW]],
        "counterexamples": failed,
        "new_values_in": fresh,
    }
    if not keys:
        status, action = "no_match", "Проверьте единицы, типы, границу префикса и постоянство смещения."
    elif not survivors:
        status, action = "contradicted", "Проверьте метки и версию формата на первом контрпримере."
    elif len(survivors) > 1:
        result.update(
            status="ambiguous", next=experiment(survivors, values | {s.values[name] for s in check})
        )
        return result
    elif len(keys) > 1:
        status, action = (
            "narrowed",
            "Перенесите текущий контроль в samples и проверьте результат на новом holdout.",
        )
    elif not fresh:
        status, action = "candidate", "Нужен отдельный holdout с новым известным значением этого поля."
    else:
        status, action = "verified", None
    result["status"] = status
    if action:
        result["next"] = {"action": action}
    if len(survivors) == 1:
        pos = location(survivors[0])
        a, b = pos["offset"], pos["offset"] + pos["width"]
        # Extremes expose width and sign limits. Prefer an unseen label from controls.
        low = min(train, key=lambda r: r.values[name])
        high = max(train, key=lambda r: r.values[name])
        proof = list(dict.fromkeys([train[0].name, low.name, high.name, train[1].name]))
        if check:
            proof.append(fresh[0] if fresh else check[0].name)
        result["witnesses"] = [
            {"id": r.name, "hex": r.prefix[a:b].hex(), "label": r.values[name], "set": group}
            for group, rows in (("samples", train), ("holdout", check))
            for r in rows
            if r.name in proof
        ]
    return result


def infer(path):
    spec = document(path)
    train, controls, constraints, magic = read_samples(spec, path.resolve().parent)
    width = min(len(r.prefix) for r in train)
    fields = {
        name: fit(train, controls, name, constraints.get(name, INTEGERS), width, len(magic))
        for name in sorted(train[0].values)
    }
    occupied = defaultdict(list)
    for name, field in fields.items():
        if field["status"] == "verified":
            loc = field["candidates"][0]
            for i in range(loc["offset"], loc["offset"] + loc["width"]):
                occupied[i].append(name)
    overlaps = sorted({tuple(names) for names in occupied.values() if len(names) > 1})
    schema = None
    if not overlaps and all(f["status"] == "verified" for f in fields.values()):
        schema = {
            "format": "reverse-lab/1",
            "magic_hex": magic.hex(),
            "fields": {name: f["candidates"][0] for name, f in fields.items()},
        }
    return {
        "status": "ready" if schema else "unresolved",
        "scanned_bytes": width,
        "samples": [row.source() for row in train],
        "holdout": [row.source() for row in controls],
        "byte_map": spans(train, width),
        "fields": fields,
        "overlaps": overlaps,
        "schema": schema,
    }


def decode(schema_path, path):
    schema = document(schema_path)
    require(
        schema.get("format") == "reverse-lab/1" and set(schema) == {"format", "magic_hex", "fields"},
        "Ожидается схема reverse-lab/1",
    )
    fields, magic = schema["fields"], unhex(schema["magic_hex"])
    require(
        isinstance(fields, dict) and 1 <= len(fields) <= 32 and len(magic) <= MAX_PREFIX,
        "Неверный состав схемы",
    )
    data = read_file(path, MAX_SAMPLE)
    require(data.startswith(magic), "Не совпадает заданная сигнатура")
    used, values = set(), {}
    for name, loc in fields.items():
        require(
            valid_name(name) and isinstance(loc, dict) and set(loc) == {"offset", "width", "type"},
            "Неверное описание поля",
        )
        kind, offset, width = loc["type"], loc["offset"], loc["width"]
        require(
            isinstance(kind, str)
            and kind in FORMATS
            and type(width) is int
            and width == struct.calcsize(FORMATS[kind]),
            f"{name} — не согласованы тип и размер",
        )
        end = offset + width if type(offset) is int else -1
        require(
            type(offset) is int and len(magic) <= offset and end <= min(len(data), MAX_PREFIX),
            f"{name} — поле выходит за границы",
        )
        region = range(offset, end)
        require(used.isdisjoint(region), f"{name} — наложение полей")
        used.update(region)
        value = struct.unpack_from(FORMATS[kind], data, offset)[0]
        require(math.isfinite(value), f"{name} — нечисловое значение или бесконечность")
        values[name] = dict(loc, hex=data[offset:end].hex(), value=value)
    return {"status": "decoded", "sha256": hashlib.sha256(data).hexdigest(), "fields": values}
