"""Read bounded, file-backed metadata. Never load a target as a module or extract it."""

import hashlib
import struct
from collections import Counter

from layout import read_file, require

MAX_IMAGE = 128 * 1024 * 1024
MAX_REGIONS = 2048


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def region(data, start, size):
    require(
        0 <= start <= len(data) and 0 <= size <= len(data) - start,
        f"Диапазон [{start}, {start + size}) выходит за {len(data)} байт",
    )
    return memoryview(data)[start : start + size]


def unpack(data, pos, fmt):
    return struct.unpack(fmt, region(data, pos, struct.calcsize(fmt)))


def label(data):
    return bytes(data).split(b"\0", 1)[0].decode("ascii", errors="backslashreplace")


def block(data, name, start, size, **tags):
    region(data, start, size)
    return dict(name=name, offset=start, size=size, **tags)


def pe(data):
    (pos,) = unpack(data, 60, "<I")
    require(pos >= 64 and region(data, pos, 4) == b"PE\0\0", "После MZ не найден корректный заголовок PE")
    machine, count, opt_size = unpack(data, pos + 4, "<HH12xH")
    require(1 <= count <= 96, "Не поддерживается число секций PE")
    opt = region(data, pos + 24, opt_size)
    (magic,) = unpack(opt, 0, "<H")
    require(magic in (0x10B, 0x20B), "Неизвестный OptionalHeader PE")
    bits = 32 if magic == 0x10B else 64
    dirs = 96 if bits == 32 else 112
    (ndirs,) = unpack(opt, dirs - 4, "<I")
    require(dirs + ndirs * 8 <= opt_size, "Каталоги PE выходят за заголовок")
    sections, mappings = [], []
    for i in range(count):
        at = pos + 24 + opt_size + 40 * i
        name, virtual_size, rva, size, start, flags = unpack(data, at, "<8sIIII12xI")
        sections.append(block(data, label(name), start, size, flags=flags, virtual_size=virtual_size))
        mappings.append((rva, start, size))
    clr = "no_directory"
    if ndirs > 14:
        cli, length = unpack(opt, dirs + 14 * 8, "<II")
        if cli or length:
            clr = "unconfirmed"

            def mapped(addr, span):
                matches = [off + addr - va for va, off, n in mappings if va <= addr and addr + span <= va + n]
                return matches[0] if len(matches) == 1 else None

            off = mapped(cli, length)
            if off is not None and cli and length >= 72:
                cb, meta, nbytes = unpack(data, off, "<I4xII")
                ptr = mapped(meta, nbytes)
                if (
                    72 <= cb <= length
                    and meta
                    and nbytes >= 20
                    and ptr is not None
                    and data[ptr : ptr + 4] == b"BSJB"
                ):
                    clr = "cli_and_metadata_signature"
    return {
        "format": "PE",
        "bits": bits,
        "byte_order": "little",
        "machine": machine,
        "arch": {0x14C: "x86", 0x8664: "x86_64", 0xAA64: "arm64", 0x1C4: "arm"}.get(machine),
        "clr": clr,
    }, sections


def elf(data):
    cls, order, version = unpack(data, 4, "BBB")
    require(cls in (1, 2) and order in (1, 2) and version == 1, "Некорректный ELF ident")
    byteorder = "<" if order == 1 else ">"
    fmt = byteorder + ("HHIIIIIHHHHHH" if cls == 1 else "HHIQQQIHHHHHH")
    h = unpack(data, 16, fmt)
    machine, pos, stride, count, names = h[1], h[5], *h[-3:]
    require(h[2] == 1 and h[7] == 16 + struct.calcsize(fmt), "Некорректный размер или версия ELF")
    info = {
        "format": "ELF",
        "bits": cls * 32,
        "byte_order": "little" if order == 1 else "big",
        "machine": machine,
        "arch": {3: "x86", 62: "x86_64", 40: "arm", 183: "arm64", 8: "mips", 243: "riscv", 21: "ppc64"}.get(
            machine
        ),
    }
    if not pos and not count and not names:
        return info, []
    fmt = byteorder + ("IIIIIIIIII" if cls == 1 else "IIQQQQIIQQ")
    require(pos >= h[7] and stride >= struct.calcsize(fmt), "Некорректная таблица секций ELF")
    section0 = unpack(data, pos, fmt)
    count = count or section0[5]
    names = section0[6] if names == 0xFFFF else names
    require(1 <= count <= MAX_REGIONS and names < count, "Не поддерживается число или индекс секций ELF")
    region(data, pos, stride * count)
    entries = [unpack(data, pos + i * stride, fmt) for i in range(count)]
    strings = b""
    if names:
        table = entries[names]
        require(table[1] == 3 and table[5] <= 4 * 1024 * 1024, "Ожидается ограниченная таблица строк ELF")
        strings = bytes(region(data, table[4], table[5]))
    result = []
    for idx, kind, flags, _, start, size, *_ in entries[1:]:
        name = ""
        if names:
            end = strings.find(b"\0", idx, idx + 1025)
            require(end != -1, "Нет имени секции в таблице ELF")
            name = label(strings[idx:end])
        if kind == 8:  # SHT_NOBITS has a logical size but no corresponding file bytes.
            result.append(
                {
                    "name": name,
                    "offset": None,
                    "size": 0,
                    "sha256": None,
                    "virtual_size": size,
                    "flags": flags,
                    "kind": kind,
                }
            )
        elif kind:
            result.append(block(data, name, start, size, kind=kind, flags=flags))
    return info, result


MACH = {
    bytes.fromhex(magic): (sign, bits)
    for magic, sign, bits in [
        ("cefaedfe", "<", 32),
        ("cffaedfe", "<", 64),
        ("feedface", ">", 32),
        ("feedfacf", ">", 64),
    ]
}


def mach(data):
    sign, bits = MACH[data[:4]]
    machine, count, total = unpack(data, 4, sign + "I8xII")
    pos = 32 if bits == 64 else 28
    end = pos + total
    region(data, pos, total)
    require(count <= 4096, "Слишком много команд Mach-O")
    parts = []
    for _ in range(count):
        op, n = unpack(data, pos, sign + "II")
        require(n >= 8 and pos + n <= end, "Неверная длина команды Mach-O")
        if op == (0x19 if bits == 64 else 1):
            cmd = region(data, pos, n)
            name, start, size = unpack(cmd, 8, sign + ("16s16xQQ" if bits == 64 else "16s8xII"))
            require(n >= (72 if bits == 64 else 56), "Неполный сегмент Mach-O")
            parts.append(block(data, label(name), start, size))
        pos += n
    require(pos == end, "Размер списка команд Mach-O не совпадает с заголовком")
    return {
        "format": "Mach-O",
        "machine": machine,
        "bits": bits,
        "byte_order": "little" if sign == "<" else "big",
        "arch": {7: "x86", 0x1000007: "x86_64", 12: "arm", 0x100000C: "arm64"}.get(machine),
    }, parts


def wasm(data):
    require(data[4:8] == b"\x01\0\0\0", "Поддерживается только WebAssembly core v1")
    pos, parts = 8, []
    while pos < len(data):
        code = data[pos]
        pos += 1
        size = 0
        for i in range(5):
            (byte,) = unpack(data, pos, "B")
            pos += 1
            size |= (byte & 127) << (7 * i)
            if byte < 128:
                break
        require(byte < 128 and size < 2**32 and len(parts) < MAX_REGIONS, "Неверное описание секции Wasm")
        parts.append(block(data, f"section-{code}", pos, size))
        pos += size
    return {"format": "Wasm", "version": 1}, parts


def archive(data):
    # Classic single-disk ZIP only. Use central directory lengths even with data descriptors.
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    require(end >= 0, "Нет конца центрального каталога ZIP")
    disk, other, per_disk, count, length, pos, comment = unpack(data, end + 4, "<4H2IH")
    require(
        not disk
        and not other
        and per_disk == count
        and count <= MAX_REGIONS
        and pos + length == end
        and end + 22 + comment == len(data),
        "Неполный или неподдерживаемый ZIP (размер, ZIP64, тома)",
    )
    parts = []
    for _ in range(count):
        tag, flags, method, sz, raw, n, extra, desc, off = unpack(data, pos, "<4s4xHH8xIIHHH8xI")
        require(tag == b"PK\x01\x02" and n <= 1024 and raw < 0xFFFFFFFF, "Неверная запись каталога ZIP")
        name = bytes(region(data, pos + 46, n))
        local, local_flags, local_method, ln, ex = unpack(data, off, "<4s2xHH16xHH")
        require(
            local == b"PK\x03\x04"
            and ln == n
            and local_flags == flags
            and local_method == method
            and region(data, off + 30, ln) == name,
            "Локальная запись ZIP расходится с каталогом",
        )
        start = off + 30 + ln + ex
        require(start + sz <= end - length, "Данные ZIP выходят за начало каталога")
        parts.append(
            block(
                data,
                name.decode("utf-8" if flags & 2048 else "cp437"),
                start,
                sz,
                method=method,
                uncompressed_size=raw,
                encrypted=bool(flags & 1),
            )
        )
        pos += 46 + n + extra + desc
    require(pos == end, "Длина каталога ZIP не совпала")
    names = {item["name"] for item in parts}
    hints = [name for name in ("AndroidManifest.xml", "classes.dex", "META-INF/MANIFEST.MF") if name in names]
    return {"format": "ZIP", "markers": hints, "hash_scope": "stored_bytes"}, parts


def inspect_image(path):
    return describe(path, read_file(path, MAX_IMAGE))


def describe(path, data):
    require(data, "Пустой файл")
    result = {"file": path.name, "size": len(data), "sha256": fingerprint(data)}
    reader = MACH.get(data[:4]) and mach
    for magic, parse in (
        (b"MZ", pe),
        (b"\x7fELF", elf),
        (b"\0asm", wasm),
        (b"PK\x03\x04", archive),
        (b"PK\x05\x06", archive),
    ):
        if data.startswith(magic):
            reader = parse
            break
    if reader is None:
        return dict(result, status="unknown", header={"format": None}, regions=[])
    try:
        header, parts = reader(data)
        # Keep work proportional to file size even when many entries share bytes.
        require(
            sum(p["size"] for p in parts) <= 2 * len(data), "Сумма длин областей больше двух размеров файла"
        )
        for part in parts:
            if part["offset"] is not None:
                part["sha256"] = fingerprint(region(data, part["offset"], part["size"]))
    except ValueError as exc:
        return dict(result, status="incomplete", reason=str(exc), header={"format": None}, regions=[])
    return dict(result, status="parsed", header=header, regions=parts)


def common_edge(a, b, limit, reverse=False):
    """Compare blocks before scanning the first nonmatching block bytewise."""
    same = 0
    while same < limit:
        end = min(limit, same + 65536)
        x, y = ((buf[len(buf) - end : len(buf) - same] if reverse else buf[same:end]) for buf in (a, b))
        if x == y:
            same = end
            continue
        if reverse:
            x, y = x[::-1], y[::-1]
        return same + next(i for i, (p, q) in enumerate(zip(x, y)) if p != q)
    return same


def byte_window(a, b):
    """One bounding interval per file, with disjoint common prefix and suffix."""
    n = min(len(a), len(b))
    first = common_edge(a, b, n)
    last = common_edge(a, b, n - first, reverse=True)
    return {"prefix": first, "suffix": last, "a": [first, len(a) - last], "b": [first, len(b) - last]}


def compare(left, right):
    raw_a, raw_b = read_file(left, MAX_IMAGE), read_file(right, MAX_IMAGE)
    a, b = describe(left, raw_a), describe(right, raw_b)
    result = {
        "a": {k: v for k, v in a.items() if k != "regions"},
        "b": {k: v for k, v in b.items() if k != "regions"},
        "identical": raw_a == raw_b,
        "byte_window": byte_window(raw_a, raw_b),
    }
    if a["status"] == b["status"] == "unknown":
        return dict(
            result, status="bytewise", reason="Оба формата неизвестны. Установлены только границы различий."
        )
    if not a["header"]["format"] or a["header"]["format"] != b["header"]["format"]:
        return dict(result, status="unmatched", reason="Нет двух разобранных заголовков одного формата")
    fields = sorted(a["header"].keys() | b["header"].keys())
    changes = {
        k: [a["header"].get(k), b["header"].get(k)]
        for k in fields
        if a["header"].get(k) != b["header"].get(k)
    }
    ca, cb = (Counter(p["name"] for p in item["regions"]) for item in (a, b))
    left, right = ({p["name"]: p for p in item["regions"]} for item in (a, b))
    items = []
    for name in sorted(ca.keys() | cb.keys()):
        if not name or max(ca[name], cb[name]) > 1:
            items.append({"name": name, "status": "ambiguous", "counts": [ca[name], cb[name]]})
            continue
        x, y = left.get(name), right.get(name)
        if x is None or y is None:
            status = "added" if x is None else "removed"
        elif x["sha256"] != y["sha256"]:
            status = "changed"
        elif any(x.get(k) != y.get(k) for k in (x.keys() | y.keys()) - {"offset"}):
            status = "metadata"
        elif x["offset"] != y["offset"]:
            status = "moved"
        else:
            status = "same"
        items.append({"name": name, "status": status, "a": x, "b": y})
    return dict(
        result,
        status="compared",
        header_changes=changes,
        counts=dict(Counter(r["status"] for r in items)),
        regions=[r for r in items if r["status"] != "same"],
    )
