"""Produce a structural inventory of two Git snapshots without running either project."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

ADAPTERS = "6f1baf7f8f3988e71a0c01a2269a72ef5fc0af06"
ORIGINAL = "b972ad0e90f26d8f044828f004da22a4a585da12"


def snapshot(root, rev):
    def git(*args, data=None):
        return subprocess.check_output(["git", "-C", str(root), *args], input=data)

    names = git("ls-tree", "-r", "--name-only", "-z", rev).decode().split("\0")
    paths = sorted(p for p in names if p.split("/")[-1] == "SKILL.md")
    table = "skills/config/routing.json"
    routes = {}
    if table in names:
        cfg = json.loads(git("show", rev + ":" + table))
        routes = {"skills/" + v["skill"]: k for k, v in cfg["routes"].items()}
        if not set(routes).issubset(paths):
            raise ValueError("Missing routing targets")
    request = "".join(rev + ":" + path + "\n" for path in paths)
    stream = git("cat-file", "--batch", data=request.encode())
    for path in paths:
        header, stream = stream.split(b"\n", 1)
        size = int(header.split()[-1])
        body, stream = stream[:size], stream[size + 1 :]
        text = body.decode("utf-8-sig")
        headings = len(re.findall(r"^##\s", text, flags=re.MULTILINE))
        yield [
            rev[:7],
            path,
            routes.get(path, "-"),
            str(len(text.splitlines())),
            str(headings),
            hashlib.sha256(body).hexdigest(),
        ]


def inventory(adapters, upstream):
    lines = ["revision\tpath\troute\tlines\th2_markers\tsha256"]
    for root, rev in [(adapters, ADAPTERS), (upstream, ORIGINAL)]:
        lines.extend("\t".join(row) for row in snapshot(root, rev))
    return ("\n".join(lines) + "\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapters", type=Path)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("--write", action="store_true", help="refresh docs/inventory.tsv")
    args = parser.parse_args()
    dest = Path(__file__).resolve().parents[1] / "docs/inventory.tsv"
    data = inventory(args.adapters, args.upstream)
    if args.write:
        dest.write_bytes(data)
    if dest.read_bytes() != data:
        raise SystemExit("inventory.tsv differs from snapshots")
    print("Matched", len(data.splitlines()) - 1, "SKILL.md files")
