"""API route inventory: every route the combined app mounts, with its product, handler, access check and the evidence
of who calls it (frontend source, backend tests, scripts and external clients).

Run from the repository root:
    SECRET_KEY=... TOKEN_ENCRYPTION_KEY=... DATABASE_URL=sqlite+aiosqlite:///:memory: \
        .venv/bin/python backend/tools/route_inventory.py [--json out.json] [--markdown docs/API_ROUTE_INVENTORY.md]

Evidence is textual: a route counts as used by the frontend when a path string in frontend/src matches its template
(`${...}` in a template literal matches one path segment). A route with no evidence is reported as "unknown usage",
never as unused: it may be called by an external client, a browser link or a string built at run time.
"""
from __future__ import annotations

import argparse
import inspect
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

# callers outside the browser UI: path prefix -> who
EXTERNAL = {
    "/api/ingest": "log sources / collectors (token auth)",
    "/api/health": "container health checks", "/api/ready": "container readiness, deploy scripts",
    "/api/metrics": "Prometheus scrape (administrators)",
"/api/access": "device access gateway clients",
    "/api/wireless/integrations": "wireless controller webhooks",
    "/api/tacacs/ingest": "TACACS+ accounting forwarder",
    "/api/rum/ingest": "Sentinel RUM browser SDK",
}

SEG = re.compile(r"\{[^}]+\}")


STR = re.compile(r"""(["'`])(/(?:api/)?[a-zA-Z][^"'`\s?#]*)\1""")


def client_paths(root: Path, globs: tuple[str, ...], api_prefix_optional: bool) -> dict[str, set[str]]:
    """path template found in source -> files. Template-literal holes become one segment `__VAR__`."""
    out: dict[str, set[str]] = defaultdict(set)
    for g in globs:
        for f in root.glob(g):
            if "node_modules" in f.parts or f.name.endswith(".d.ts"):
                continue
            text = f.read_text(errors="ignore")
            for m in STR.finditer(text):
                p = m.group(2)
                p = re.sub(r"\$\{[^}]*\}", "__VAR__", p).rstrip("/")
                if not p.startswith("/api/"):
                    if not api_prefix_optional:
                        continue
                    p = "/api" + p
                out[p].add(str(f.relative_to(ROOT)))
    return out


def _segs_match(route: str, client: str) -> bool:
    """Segment-wise: a route parameter matches any client segment, a client `${...}` hole matches any route segment."""
    r, c = route.strip("/").split("/"), client.strip("/").split("/")
    if r and r[-1].endswith(":path}"):
        if len(c) < len(r):
            return False
        c = c[:len(r) - 1] + ["/".join(c[len(r) - 1:])]
    if len(r) != len(c):
        return False
    for a, b in zip(r, c):
        if a == b or SEG.fullmatch(a) or b == "__VAR__":
            continue
        if "__VAR__" in b and re.fullmatch(re.escape(b).replace("__VAR__", ".+"), a):
            continue
        if SEG.search(a) and re.fullmatch(SEG.sub(".+", re.escape(a).replace(r"\{", "{").replace(r"\}", "}")), b):
            continue
        return False
    return True


def matches(route_path: str, candidates: dict[str, set[str]]) -> set[str]:
    hits: set[str] = set()
    for p, files in candidates.items():
        if _segs_match(route_path, p):
            hits |= files
    return hits


GENERIC = re.compile(r"`\$\{(path|base|url)\}/\$\{[^}]+\}(/[a-z-]+)?`")


def generic_clients(root: Path) -> set[str]:
    """Files with a generic item client: api(`${path}/${id}`) where path is a collection passed in by the caller."""
    return {str(f.relative_to(ROOT)) for f in root.glob("**/*.tsx") if GENERIC.search(f.read_text(errors="ignore"))}


def access_of(route) -> str:
    deps = []

    def walk(d):
        for sub in d.dependencies:
            name = getattr(sub.call, "__qualname__", getattr(sub.call, "__name__", str(sub.call)))
            deps.append(name)
            walk(sub)
    walk(route.dependant)
    names = " ".join(deps)
    if "require_admin" in names:
        return "admin"
    m = re.findall(r"(require_[a-z_]+|perm\w*|need\w*)", names)
    if "current_user" in names or m:
        return "session" + (f" + {','.join(sorted(set(x for x in m if x != 'require_admin')))}" if m else "")
    if "ingest" in route.path or "token" in names.lower():
        return "token"
    return "public"


def build() -> list[dict]:
    os.environ.setdefault("ENVIRONMENT", "development")
    from app.main import create_app
    from app.products import required_product
    app = create_app()
    fe = client_paths(ROOT / "frontend/src", ("**/*.ts", "**/*.tsx"), api_prefix_optional=True)
    tests = client_paths(ROOT / "backend", ("tests/**/*.py", "tests_mcp/**/*.py"), api_prefix_optional=False)
    gen = generic_clients(ROOT / "frontend/src")
    other = client_paths(ROOT, ("scripts/**/*.sh", "scripts/**/*.py", "backend/ansible/**/*", "deploy/**/*.conf",
                                "deploy/**/*.yml", "backend/app/fgt_mcp/**/*.py", "k8s/**/*.yaml"), api_prefix_optional=False)
    rows = []
    for r in app.routes:
        methods = sorted(getattr(r, "methods", None) or [])
        if not methods or not getattr(r, "path", "").startswith("/api"):
            continue
        if r.path in ("/api/docs", "/api/openapi.json", "/api/docs/oauth2-redirect"):
            continue
        ep = getattr(r, "endpoint", None)
        mod = inspect.getmodule(ep).__name__ if ep else ""
        fe_hits, t_hits, o_hits = matches(r.path, fe), matches(r.path, tests), matches(r.path, other)
        generic = ""
        if not fe_hits and re.search(r"/\{[^}]+\}$", r.path):
            coll = matches(re.sub(r"/\{[^}]+\}$", "", r.path), fe)
            if coll and gen:
                generic = "generic item client (" + ", ".join(sorted(Path(f).stem for f in gen)) + ") on a collection used by " + \
                    ", ".join(sorted({Path(f).stem for f in coll})[:3])
        ext = next((v for k, v in EXTERNAL.items() if r.path == k or r.path.startswith(k + "/")), "")
        for meth in methods:
            if meth == "HEAD":
                continue
            if fe_hits:
                status = "active"
            elif generic:
                status = "active"
            elif ext or o_hits:
                status = "external"
            elif t_hits:
                status = "tested-only"
            else:
                status = "unknown"
            rows.append({
                "method": meth, "path": r.path, "product": required_product(r.path, meth) or "shared",
                "module": mod.replace("app.", ""), "handler": getattr(ep, "__name__", ""),
                "access": access_of(r) if hasattr(r, "dependant") else "",
                "frontend": sorted(fe_hits) or ([generic] if generic else []), "tests": sorted(t_hits), "other": sorted(o_hits), "external": ext,
                "status": status,
            })
    rows.sort(key=lambda x: (x["product"], x["path"], x["method"]))
    return rows


def markdown(rows: list[dict]) -> str:
    by = defaultdict(list)
    for r in rows:
        by[r["product"]].append(r)
    count = defaultdict(lambda: defaultdict(int))
    for r in rows:
        count[r["product"]][r["status"]] += 1
    out = ["# API route inventory", "",
           "Generated by `backend/tools/route_inventory.py` from the combined app's route table (do not edit by hand; "
           "re-run the tool). Evidence is a textual match of the route template against path strings in the frontend, "
           "the backend tests, scripts and known external callers.", "",
           "**Status meanings.** `active`: called by the web UI. `external`: called by a machine client "
           "(collector, health check, webhook, SDK). `tested-only`: only tests call it, so it is an API for "
           "integrations or a UI path built at run time. `unknown`: no evidence found; **kept** until an owner confirms "
           "it is unused (docs/API_CLEANUP_PLAN.md).", "",
           "## Summary", "", "| Product | Routes | active | external | tested-only | unknown |", "|---|---|---|---|---|---|"]
    for p in sorted(count):
        c = count[p]
        out.append(f"| {p} | {sum(c.values())} | {c['active']} | {c['external']} | {c['tested-only']} | {c['unknown']} |")
    out.append(f"| **all** | **{len(rows)}** | {sum(c['active'] for c in count.values())} | "
               f"{sum(c['external'] for c in count.values())} | {sum(c['tested-only'] for c in count.values())} | "
               f"{sum(c['unknown'] for c in count.values())} |")
    for p in sorted(by):
        out += ["", f"## {p}", "", "| Method | Path | Module.handler | Access | Status | Evidence |", "|---|---|---|---|---|---|"]
        for r in by[p]:
            ev = []
            if r["frontend"] and r["frontend"][0].startswith("generic"):
                ev.append("UI: " + r["frontend"][0])
            elif r["frontend"]:
                ev.append("UI: " + ", ".join(Path(f).stem for f in r["frontend"][:3]) + ("…" if len(r["frontend"]) > 3 else ""))
            if r["external"]:
                ev.append(r["external"])
            if r["other"]:
                ev.append("scripts: " + ", ".join(Path(f).name for f in r["other"][:2]))
            if r["tests"]:
                ev.append(f"tests: {len(r['tests'])}")
            out.append(f"| {r['method']} | `{r['path']}` | {r['module']}.{r['handler']} | {r['access']} | {r['status']} | "
                       f"{'; '.join(ev) or '—'} |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--markdown")
    a = ap.parse_args()
    rows = build()
    if a.json:
        Path(a.json).write_text(json.dumps(rows, indent=1))
    if a.markdown:
        Path(a.markdown).write_text(markdown(rows))
    c = defaultdict(int)
    for r in rows:
        c[r["status"]] += 1
    print(len(rows), dict(c))
