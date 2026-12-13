"""Web service: upload a file, get the triage report as a page or as JSON.

Configuration (environment):
    TRIAGE_DATA         report directory (default ./data)
    TRIAGE_MAX_UPLOAD   upload limit in bytes (default 32 MiB)
    TRIAGE_WORKERS      concurrent analyses (default 2)
    TRIAGE_TOKEN        if set, uploads need "Authorization: Bearer <token>" (API) or the
                        token field (form)
    TRIAGE_<TOOL>       paths of filescope, x64dis, x64emu (default: PATH)

Uploaded files are written to a private temporary directory, analyzed, and deleted. Nothing in a
sample is ever executed natively: x64emu interprets code and refuses every system call.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from . import __version__
from .pipeline import MALICIOUS, SUSPICIOUS, Options, analyze
from .tools import Tools

DATA = Path(os.environ.get("TRIAGE_DATA", "data"))
MAX_UPLOAD = int(os.environ.get("TRIAGE_MAX_UPLOAD", str(32 << 20)))
WORKERS = int(os.environ.get("TRIAGE_WORKERS", "2"))
TOKEN = os.environ.get("TRIAGE_TOKEN", "")
REPORT_ID = re.compile(r"^[0-9a-f]{64}(-linux|-windows)?$")

app = FastAPI(title="triage-lab", version=__version__, docs_url="/api/docs", redoc_url=None)
_slots = asyncio.Semaphore(WORKERS)
_tools = Tools.discover()

CSS = """
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;
--ok:#3fb950;--warn:#d29922;--bad:#f85149}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,sans-serif}
main{max-width:1060px;margin:0 auto;padding:28px 20px 60px}a{color:var(--accent);text-decoration:none}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.muted{color:var(--muted)}.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:16px 18px}
form.upload{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
input,select,button{font:inherit;color:var(--text);background:#0d1117;border:1px solid var(--line);border-radius:6px;padding:7px 10px}
button{background:#238636;border-color:#2ea043;cursor:pointer;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500}code,td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;word-break:break-all}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-weight:700;font-size:13px}
.ok{background:rgba(63,185,80,.15);color:var(--ok)}.warn{background:rgba(210,153,34,.15);color:var(--warn)}.bad{background:rgba(248,81,73,.15);color:var(--bad)}
.sev-high,.sev-critical{color:var(--bad)}.sev-medium{color:var(--warn)}.sev-low,.sev-info{color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}.kv b{display:block;color:var(--muted);font-weight:500;font-size:12px}
pre{white-space:pre-wrap;word-break:break-all;margin:0}td.nowrap{white-space:nowrap;word-break:normal}
"""

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    return response


# ------------------------------------------------------------------------------- storage
def _path(report_id: str) -> Path:
    if not REPORT_ID.match(report_id):
        raise HTTPException(404, "no such report")
    return DATA / f"{report_id}.json"


def _load(report_id: str) -> dict[str, Any]:
    p = _path(report_id)
    if not p.is_file():
        raise HTTPException(404, "no such report")
    return json.loads(p.read_text())


def _save(report_id: str, report: dict[str, Any]) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = _path(report_id).with_suffix(".tmp")
    tmp.write_text(json.dumps(report))
    tmp.replace(_path(report_id))


def _recent(n: int = 15) -> list[dict[str, Any]]:
    if not DATA.is_dir():
        return []
    files = sorted(DATA.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:n]
    out = []
    for f in files:
        try:
            r = json.loads(f.read_text())
            out.append({"id": f.stem, "name": r["name"], "score": r["verdict"]["score"], "label": r["verdict"]["label"]})
        except (OSError, ValueError, KeyError):
            continue
    return out


# ------------------------------------------------------------------------------- analysis
def _check_token(supplied: str | None) -> None:
    if TOKEN and not (supplied and hmac.compare_digest(supplied.encode(), TOKEN.encode())):
        raise HTTPException(401, "missing or wrong token")


async def _receive(upload: UploadFile, directory: Path) -> Path:
    target = directory / "sample"
    size = 0
    with target.open("wb") as out:
        while chunk := await upload.read(1 << 20):
            size += len(chunk)
            if size > MAX_UPLOAD:
                raise HTTPException(413, f"file larger than {MAX_UPLOAD} bytes")
            out.write(chunk)
    if size == 0:
        raise HTTPException(400, "empty file")
    return target


async def _analyze_upload(upload: UploadFile, shellcode: str | None) -> tuple[str, dict[str, Any]]:
    if shellcode not in (None, "", "linux", "windows"):
        raise HTTPException(400, "shellcode must be linux or windows")
    shellcode = shellcode or None
    name = Path(upload.filename or "sample").name[:200] or "sample"
    if _tools.filescope is None:
        raise HTTPException(503, "filescope is not installed")
    with tempfile.TemporaryDirectory(prefix="triage-") as d:
        path = await _receive(upload, Path(d))
        async with _slots:
            report = await run_in_threadpool(analyze, path, _tools, Options(shellcode=shellcode), name)
    report_id = report["sha256"] + (f"-{shellcode}" if shellcode else "")
    report["id"] = report_id
    _save(report_id, report)
    return report_id, report


@app.post("/api/analyze")
async def api_analyze(file: UploadFile = File(...), shellcode: str | None = Form(None), authorization: str | None = Header(None)):
    _check_token(authorization.removeprefix("Bearer ").strip() if authorization else None)
    _, report = await _analyze_upload(file, shellcode)
    return JSONResponse(report)


@app.post("/analyze")
async def form_analyze(file: UploadFile = File(...), shellcode: str = Form(""), token: str = Form("")):
    _check_token(token or None)
    report_id, _ = await _analyze_upload(file, shellcode)
    return RedirectResponse(f"/reports/{report_id}", status_code=303)


@app.get("/api/reports/{report_id}")
def api_report(report_id: str):
    return JSONResponse(_load(report_id))


@app.get("/healthz")
def healthz():
    missing = _tools.missing()
    return JSONResponse({"status": "ok" if not missing else "degraded", "missing_tools": missing, "version": __version__},
                        status_code=200 if "filescope" not in missing else 503)


@app.get("/static/style.css")
def style():
    return Response(CSS, media_type="text/css", headers={"Cache-Control": "max-age=3600"})


# ------------------------------------------------------------------------------- pages
e = html.escape


def _badge(score: int, text: str) -> str:
    cls = "bad" if score >= MALICIOUS else "warn" if score >= SUSPICIOUS else "ok"
    return f'<span class="badge {cls}">{e(text)} · {score}/100</span>'


def _page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)}</title>
<link rel="stylesheet" href="/static/style.css"></head><body><main>
<p class="muted"><a href="/">triage-lab</a> · static analysis, disassembly and emulation</p>{body}</main></body></html>""")


@app.get("/", response_class=HTMLResponse)
def index():
    token_field = '<input type="password" name="token" placeholder="token" required>' if TOKEN else ""
    rows = "".join(
        f'<tr><td><a href="/reports/{e(r["id"])}">{e(r["name"])}</a></td><td>{_badge(r["score"], r["label"])}</td>'
        f'<td class="mono muted">{e(r["id"][:16])}…</td></tr>'
        for r in _recent()
    ) or '<tr><td colspan="3" class="muted">No reports yet.</td></tr>'
    missing = _tools.missing()
    warning = f'<p class="sev-medium">Not installed: {e(", ".join(missing))}. Those stages are skipped.</p>' if missing else ""
    return _page("triage-lab", f"""
<h1>Analyze a file</h1>
<p class="muted">Identification, nested content and indicators (filescope), function discovery (x64dis) and
emulated execution of x86-64 code (x64emu). Samples are never run natively and are deleted after analysis.</p>
{warning}
<div class="panel"><form class="upload" method="post" action="/analyze" enctype="multipart/form-data">
<input type="file" name="file" required>
<select name="shellcode"><option value="">detect type</option><option value="linux">raw shellcode (Linux)</option>
<option value="windows">raw shellcode (Windows)</option></select>{token_field}
<button type="submit">Analyze</button></form>
<p class="muted">Up to {MAX_UPLOAD // (1 << 20)} MiB. API: <code>curl -F file=@sample.exe {{host}}/api/analyze</code> · <a href="/api/docs">docs</a></p></div>
<h2>Recent reports</h2><table><tr><th>file</th><th>verdict</th><th>id</th></tr>{rows}</table>""")


@app.get("/reports/{report_id}", response_class=HTMLResponse)
def report_page(report_id: str):
    r = _load(report_id)
    v = r["verdict"]
    static = r.get("static") or {}
    root = static.get("root", {})
    parts = [f"""<h1>{e(r['name'])}</h1>
<p>{_badge(v['score'], v['label'])} <a href="/api/reports/{e(report_id)}">JSON</a></p>
<div class="panel grid">
<div class="kv"><b>type</b>{e(root.get('description', '?'))}</div>
<div class="kv"><b>size</b>{r['size']:,} bytes</div>
<div class="kv"><b>entropy</b>{e(str(root.get('entropy', '?')))}</div>
<div class="kv"><b>analysis time</b>{r['seconds']} s</div></div>
<p class="mono muted">sha256 {e(r['sha256'])}<br>md5 {e(root.get('md5', ''))} · sha1 {e(root.get('sha1', ''))}</p>"""]

    if v["reasons"]:
        items = "".join(f'<tr><td class="sev-{e(x["severity"])}">{e(x["severity"])}</td><td>{e(x["source"])}</td><td>{e(x["message"])}</td></tr>' for x in v["reasons"])
        parts.append(f"<h2>Why</h2><table><tr><th>severity</th><th>source</th><th>finding</th></tr>{items}</table>")

    findings = root.get("findings", [])
    if findings:
        items = "".join(f'<tr><td class="sev-{e(f["severity"])}">{e(f["severity"])}</td><td>{e(f["category"])}</td><td>{e(f["message"])}'
                        f'{"<br><span class=muted>" + e(f["detail"]) + "</span>" if f.get("detail") else ""}</td></tr>' for f in findings)
        parts.append(f"<h2>Static findings</h2><table><tr><th>severity</th><th>category</th><th>finding</th></tr>{items}</table>")

    if root.get("info"):
        items = "".join(f'<tr><td>{e(k)}</td><td class="mono">{e(str(val))}</td></tr>' for k, val in root["info"].items())
        parts.append(f"<h2>File details</h2><table>{items}</table>")

    indicators = r.get("indicators", [])
    if indicators:
        items = "".join(f'<tr><td>{e(i["kind"])}</td><td class="mono">{e(i["value"])}</td><td class="mono muted">{e(i.get("where", ""))}</td></tr>'
                        for i in indicators[:300])
        parts.append(f"<h2>Indicators</h2><table><tr><th>kind</th><th>value</th><th>found in</th></tr>{items}</table>")

    def tree(node: dict[str, Any], depth: int = 0) -> str:
        out = f'<tr><td class="mono">{"&nbsp;&nbsp;" * depth}{e(node.get("name", ""))}</td><td>{e(node.get("description", ""))}</td><td>{node.get("size", 0):,}</td></tr>'
        for child in node.get("children", [])[:200]:
            out += tree(child, depth + 1)
        return out

    if root.get("children"):
        parts.append(f"<h2>Contents</h2><table><tr><th>object</th><th>type</th><th>bytes</th></tr>{tree(root)}</table>")

    if r.get("rules"):
        items = "".join(f'<tr><td class="mono nowrap">{e(m["rule"])}</td><td>{e(m["attack"])}</td><td>{e(m["description"])}</td>'
                        f'<td class="mono muted">{e(", ".join(m["strings"]))}</td></tr>' for m in r["rules"])
        parts.append(f"<h2>YARA</h2><table><tr><th>rule</th><th>ATT&amp;CK</th><th>description</th><th>strings</th></tr>{items}</table>")

    code = r.get("code")
    if code:
        items = "".join(f'<tr><td class="mono">{e(f["address"])}</td><td class="mono">{e(f["name"])}</td><td>{f["complexity"]}</td>'
                        f'<td>{f["blocks"]}</td><td>{f["instructions"]}</td></tr>' for f in code["most_complex"][:12])
        parts.append(f"""<h2>Code</h2><p class="muted">{code['functions']} functions, {code['instructions']:,} instructions,
{code['named']} with symbol names. Most complex first:</p>
<table><tr><th>address</th><th>function</th><th>complexity</th><th>blocks</th><th>instructions</th></tr>{items}</table>""")

    dyn = r.get("dynamic")
    if dyn:
        stop = dyn.get("stop", {})
        calls = "".join(f'<tr><td>{c.get("insn", "")}</td><td class="mono nowrap">{e(str(c.get("rip", "")))}</td><td class="mono nowrap">{e(c["name"])}</td>'
                        f'<td class="nowrap">{e(c.get("tag", ""))}</td><td class="mono">{e(c.get("detail", ""))}</td></tr>' for c in dyn.get("syscalls", [])[:500])
        layers = "".join(f'<tr><td>{x["number"]}</td><td class="mono">{e(x["start"])}–{e(x["end"])}</td><td class="mono">{e(x["writer"])}</td>'
                         f'<td>{x["at_instruction"]}</td></tr>' for x in dyn.get("layers", []))
        parts.append(f"""<h2>Emulation</h2><p class="muted">{e(dyn.get('kind', ''))}: stopped ({e(stop.get('reason', ''))}
{e(stop.get('detail', ''))}) after {dyn.get('instructions', 0):,} instructions. No call below reached a real system.</p>
<table><tr><th>insn</th><th>caller</th><th>call</th><th>tag</th><th>details</th></tr>{calls}</table>""")
        if layers:
            parts.append(f"<h2>Code generated at run time</h2><table><tr><th>layer</th><th>range</th><th>written by</th><th>at instruction</th></tr>{layers}</table>")
        if dyn.get("stdout"):
            parts.append(f'<h2>Output</h2><div class="panel"><pre>{e(dyn["stdout"][:4000])}</pre></div>')

    for stage, message in r.get("errors", {}).items():
        parts.append(f'<p class="sev-medium">{e(stage)} analysis failed: {e(message)}</p>')
    return _page(f"{r['name']} · triage-lab", "".join(parts))


def main() -> None:
    import uvicorn

    uvicorn.run(app, host=os.environ.get("TRIAGE_HOST", "127.0.0.1"), port=int(os.environ.get("TRIAGE_PORT", "8000")))
