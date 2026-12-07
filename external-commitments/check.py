#!/usr/bin/env python3
"""Offline check of the kernel-external commitment boundary for web1 / deep1 / kline1 artifacts (research#46)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from types import ModuleType
from urllib.request import urlopen

WEB_SHA = "d8dd9202a833a683e00551112d268f63e5f16a38"
WEB_PY = "031676d2b58c2ee79839bfd10ed3f64942a2fe31d1664412280d3260a89e6158"
HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
HEX64 = re.compile(r"[0-9a-f]{64}")
MAX_BYTES = 65_536
TUPLE = {"web1_root", "web1_bytes", "parent_root", "kline1_head"}
READ = {"chain", "block_height", "block_hash", "finalized"}
# Fields the reactor kernel never reads: settlement, custody, signatures and authorship claims (DISCLAIMER).
KERNEL_FORBIDDEN = {"payTo", "payer", "x402", "signature", "sig", "owner", "holder", "royalty", "price",
                    "author", "authorship", "license", "licence", "copyright"}


class Refusal(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def load_web() -> ModuleType:
    """wetwareorg/web ref/web.py at WEB_SHA, from WEB_DIR or a cached download, refused unless its digest matches."""
    checkout = os.environ.get("WEB_DIR")
    cache = HERE / ".web" / WEB_SHA / "web.py"
    path = Path(checkout) / "ref" / "web.py" if checkout else cache
    if path.exists():
        source = path.read_bytes()
    else:
        with urlopen(f"https://raw.githubusercontent.com/wetwareorg/web/{WEB_SHA}/ref/web.py", timeout=30) as r:
            source = r.read()
    if hashlib.sha256(source).hexdigest() != WEB_PY:
        raise ValueError(f"{path} does not match wetwareorg/web@{WEB_SHA}")
    if not path.exists():
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(source)
    module = ModuleType("web")
    module.__file__ = str(path)
    sys.modules["web"] = module
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


def kline_head(text: str) -> tuple[str, list[str]]:
    """A kline1 record's %head and stage roots, after checking the head is the chain of its stage roots."""
    lines = text.split("\n")
    m = re.fullmatch(r"%kline1 stages=([1-9][0-9]?) in=[13] out=[13] uses=(0|[1-9][0-9]{0,5})(?: critic=[0-9a-f]{64})?", lines[0])
    if not m or not text.endswith("\n") or len(lines) != 3 + int(m[1]) + int(m[2]):
        raise Refusal("bad_kline", "header, line count or final LF")
    n, u = int(m[1]), int(m[2])
    stages = [re.fullmatch(rf"%stage {i} web=([0-9a-f]{{64}}) d=[13]", lines[1 + i]) for i in range(n)]
    head = re.fullmatch(r"%head ([0-9a-f]{64})", lines[1 + n])
    uses = [re.fullmatch(rf"%use {j} deep=[0-9a-f]{{64}} target=[0-9a-f]{{64}} utility=\S+", lines[2 + n + j]) for j in range(u)]
    if not all(stages) or not head or not all(uses):
        raise Refusal("bad_kline")
    stages = [s[1] for s in stages]
    h = hashlib.sha256(b"kline1").digest()
    for r in stages:
        h = hashlib.sha256(h + bytes.fromhex(r)).digest()
    if h.hex() != head[1]:
        raise Refusal("bad_kline", "head is not the chain of its stages")
    return head[1], stages


def check_read(read: dict) -> dict:
    """K8: a cited on-chain commitment is read at a finalized block, recorded by height and hash."""
    if not isinstance(read, dict) or set(read) != READ or read["finalized"] is not True:
        raise Refusal("unavailable", "not a finalized read")
    if not isinstance(read["chain"], str) or not read["chain"]:
        raise Refusal("unavailable", "chain")
    if isinstance(read["block_height"], bool) or not isinstance(read["block_height"], int) or read["block_height"] < 0:
        raise Refusal("unavailable", "block height")
    if not isinstance(read["block_hash"], str) or not re.fullmatch(r"(0x)?[0-9a-f]{64}", read["block_hash"]):
        raise Refusal("unavailable", "block hash")
    return read


def check_commitment(web, c: dict, parent: bytes | None = None, kline: str | None = None, read: dict | None = None):
    """Verify a commitment tuple from bytes alone; returns (root, bytes, decoded shape). Chain authorship is never read."""
    if not isinstance(c, dict):
        raise Refusal("bad_commitment")
    extra = set(c) - TUPLE
    if extra & KERNEL_FORBIDDEN:
        raise Refusal("bad_commitment", f"kernel never reads {sorted(extra & KERNEL_FORBIDDEN)}")
    if extra or "web1_root" not in c or "web1_bytes" not in c:
        raise Refusal("bad_commitment", "tuple is (web1_root, web1_bytes, parent_root?, kline1_head?)")
    root, blob = c["web1_root"], c["web1_bytes"]
    if not isinstance(root, str) or not HEX64.fullmatch(root) or not isinstance(blob, bytes):
        raise Refusal("bad_commitment", "web1_root is 64 lowercase hex, web1_bytes are bytes")
    if len(blob) > MAX_BYTES:
        raise Refusal("too_large", f"{len(blob)} bytes")
    if hashlib.sha256(blob).hexdigest() != root:
        raise Refusal("root_mismatch")
    web.unpack(blob)  # refuses any bytes that would not re-serialize to themselves
    levels = web.exact_decode(blob)
    for key in ("parent_root", "kline1_head"):
        v = c.get(key)
        if v is not None and (not isinstance(v, str) or not HEX64.fullmatch(v)):
            raise Refusal("bad_commitment", key)
    named = [v for v in (root, c.get("parent_root"), c.get("kline1_head")) if v is not None]
    if len(set(named)) != len(named):
        raise Refusal("bad_commitment", "K4: a web root, its parent and a kline1 head never cross")
    if c.get("parent_root") is not None:
        if parent is None:
            raise Refusal("unpinned", "parent bytes")
        if hashlib.sha256(parent).hexdigest() != c["parent_root"]:
            raise Refusal("root_mismatch", "parent")
        web.unpack(parent)
    if c.get("kline1_head") is not None:
        if kline is None:
            raise Refusal("unpinned", "kline1 record")
        head, stages = kline_head(kline)
        if head != c["kline1_head"]:
            raise Refusal("root_mismatch", "kline1 head")
        if root not in stages:
            raise Refusal("bad_commitment", "web1_root is not a stage of the K-line")
    if read is not None:
        check_read(read)
    return root, len(blob), levels.shape


def check_disclaimer(text: str) -> str:
    """The epistemic boundary is web's DISCLAIMER: a web is not a copy, a proof of authorship or a licence."""
    for phrase in ("lossy approximation", "not a copy, a proof of authorship or a licence"):
        if phrase not in text:
            raise Refusal("bad_disclaimer", phrase)
    return hashlib.sha256(text.encode()).hexdigest()


def cases(web):
    stage = (FIXTURES / "distance.web").read_bytes()
    src = (FIXTURES / "engram-a-32.web").read_bytes()
    kline = (FIXTURES / "distance.kline").read_text("ascii")
    head, _ = kline_head(kline)
    r = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    final = {"chain": "example", "block_height": 1, "block_hash": "ab" * 32, "finalized": True}
    base = {"web1_root": r(stage), "web1_bytes": stage}
    yield "minimal", base, {}, None
    yield "lineage+kline", {**base, "parent_root": r(src), "kline1_head": head}, {"parent": src, "kline": kline, "read": final}, None
    yield "root_mismatch", {**base, "web1_root": r(src)}, {}, "root_mismatch"
    yield "too_large", {"web1_root": r(b"\0" * (MAX_BYTES + 1)), "web1_bytes": b"\0" * (MAX_BYTES + 1)}, {}, "too_large"
    yield "not_web1", {"web1_root": r(b"web2"), "web1_bytes": b"web2"}, {}, "bad_magic"
    yield "payTo", {**base, "payTo": "0x0"}, {}, "bad_commitment"
    yield "author", {**base, "author": "someone"}, {}, "bad_commitment"
    yield "crossed", {**base, "kline1_head": r(stage)}, {"kline": kline}, "bad_commitment"
    yield "parent_unpinned", {**base, "parent_root": r(src)}, {}, "unpinned"
    yield "kline_not_stage", {"web1_root": r(src), "web1_bytes": src, "kline1_head": head}, {"kline": kline}, "bad_commitment"
    yield "kline_short", {**base, "kline1_head": head}, {"kline": kline.replace("stages=1", "stages=2")}, "bad_kline"
    yield "kline_huge_count", {**base, "kline1_head": head}, {"kline": kline.replace("uses=2", "uses=" + "9" * 5000)}, "bad_kline"
    yield "unfinalized", base, {"read": {**final, "finalized": False}}, "unavailable"
    yield "no_block_hash", base, {"read": {k: v for k, v in final.items() if k != "block_hash"}}, "unavailable"


def run(web) -> list[tuple[str, str]]:
    out = []
    for name, c, kw, want in cases(web):
        try:
            check_commitment(web, c, **kw)
            got = "ok"
        except (Refusal, web.Refusal) as e:
            got = e.code
        if got != (want or "ok"):
            raise AssertionError(f"{name}: {got}, want {want or 'ok'}")
        out.append((name, got))
    return out


def main() -> int:
    web = load_web()
    results = run(web)
    disclaimer = check_disclaimer((FIXTURES / "DISCLAIMER").read_text())
    print(json.dumps({"web": WEB_SHA, "cases": dict(results), "disclaimer": disclaimer}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
