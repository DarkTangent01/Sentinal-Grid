"""Source map (revision 3) decoding for JavaScript stack traces: minified file:line:column -> original file, line,
column and symbol. Only "mappings", "sources" and "names" are read; source contents are never returned."""
from __future__ import annotations

import bisect
import json
import re

_B64 = {c: i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}
MAX_MAP_BYTES = 8 * 1024 * 1024
_FRAME = re.compile(r"((?:https?://[^/\s()]+)?(/[^\s():]+)):(\d+):(\d+)")


def _vlq(seg: str) -> list[int]:
    out, shift, val = [], 0, 0
    for ch in seg:
        d = _B64.get(ch)
        if d is None:
            raise ValueError("invalid VLQ character")
        val += (d & 31) << shift
        if d & 32:
            shift += 5
            continue
        out.append(-(val >> 1) if val & 1 else val >> 1)
        shift = val = 0
    return out


class SourceMap:
    def __init__(self, raw: str | dict):
        d = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(d, dict) or d.get("version") != 3 or not isinstance(d.get("mappings"), str):
            raise ValueError("not a version 3 source map")
        if "sections" in d:
            raise ValueError("indexed source maps are not supported")
        self.sources = [str(x) for x in d.get("sources") or []]
        self.names = [str(x) for x in d.get("names") or []]
        self.lines: list[tuple[list[int], list[tuple]]] = []
        src = oline = ocol = name = 0
        for line in d["mappings"].split(";"):
            cols, segs, gcol = [], [], 0
            for seg in line.split(","):
                if not seg:
                    continue
                v = _vlq(seg)
                gcol += v[0]
                if len(v) >= 4:
                    src += v[1]
                    oline += v[2]
                    ocol += v[3]
                    nm = None
                    if len(v) >= 5:
                        name += v[4]
                        nm = name
                    cols.append(gcol)
                    segs.append((src, oline, ocol, nm))
            self.lines.append((cols, segs))

    def lookup(self, line: int, col: int) -> dict | None:
        """line and column as browsers report them (1-based line, 1-based column)."""
        if line < 1 or line > len(self.lines):
            return None
        cols, segs = self.lines[line - 1]
        i = bisect.bisect_right(cols, col - 1) - 1
        if i < 0:
            return None
        src, oline, ocol, nm = segs[i]
        return {"source": self.sources[src] if 0 <= src < len(self.sources) else "", "line": oline + 1, "column": ocol + 1,
                "name": self.names[nm] if nm is not None and 0 <= nm < len(self.names) else ""}


def symbolicate(stack: str, maps: dict[str, SourceMap]) -> list[dict]:
    """Stack frames with their original positions where a map for the frame's file path is known."""
    frames = []
    for raw in (stack or "").splitlines()[:50]:
        m = _FRAME.search(raw)
        if not m:
            if raw.strip():
                frames.append({"raw": raw.strip()[:300]})
            continue
        path, line, col = m.group(2), int(m.group(3)), int(m.group(4))
        f = {"raw": raw.strip()[:300], "file": path, "line": line, "column": col}
        sm = maps.get(path)
        if sm:
            orig = sm.lookup(line, col)
            if orig:
                f["original"] = orig
        frames.append(f)
    return frames
