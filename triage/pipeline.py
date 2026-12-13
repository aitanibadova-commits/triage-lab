"""One report from three tools.

1. filescope: identification, hashes, nested content, static findings and indicators.
2. YARA (optional): rules from a directory, such as detection-rules/yara.
3. x64dis: function discovery and section table for x86-64 ELF and PE files.
4. x64emu: emulated execution of x86-64 PE files, static ELF files and (on request) raw
   shellcode, with every system call and Windows API call recorded and refused.

The final score adds YARA matches and weighted emulator behaviors to the filescope score.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from functools import lru_cache
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .tools import Limits, ToolError, Tools, run

# Points for behaviors observed during emulation (x64emu's summary lines). One rule counts
# once per sample, however many times the behavior repeats.
BEHAVIOR_RULES: list[tuple[str, int, str]] = [
    (r"reverse shell", 45, "high"),
    (r"process injection API", 40, "high"),
    (r"autostart registry key|installs a service", 35, "high"),
    (r"keylogger", 35, "high"),
    (r"direct system calls", 30, "high"),
    (r"generates code at runtime", 25, "medium"),
    (r"tries to execute", 20, "medium"),
    (r"privilege change", 15, "medium"),
    (r"^network:", 15, "medium"),
    (r"encrypts data", 10, "medium"),
    (r"allocates RWX|makes writable memory executable", 10, "low"),
    (r"anti-debugging", 10, "low"),
    (r"uses the legacy int 0x80", 5, "low"),
    (r"fingerprints the CPU", 5, "low"),
    (r"creates mutex", 5, "low"),
    (r"resolves \d+ APIs", 5, "low"),
    (r"modifies the registry", 5, "low"),
]

SUSPICIOUS, MALICIOUS = 20, 60

# Points for a YARA match, by rule name prefix (the detection-rules naming scheme); others get 15.
YARA_POINTS = {"Shellcode_": 30, "Script_": 25, "Document_": 25, "PE_": 20}


def label(score: int) -> str:
    return "likely malicious" if score >= MALICIOUS else "suspicious" if score >= SUSPICIOUS else "no known-bad indicators"


@dataclass
class Options:
    shellcode: str | None = None          # None, "linux" or "windows": emulate raw input as code
    base: int = 0x400000
    max_instructions: int = 5_000_000
    max_functions: int = 25               # in the report, ordered by complexity
    limits: Limits = field(default_factory=Limits)
    yara_rules: str | None = field(default_factory=lambda: os.environ.get("TRIAGE_YARA_RULES"))


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _static(tools: Tools, path: Path, opts: Options) -> dict[str, Any]:
    # filescope exits 0/1/2 for its three verdicts and 3 for errors
    res = run(tools.filescope, ["--json", "--max-size", str(64 << 20), str(path)], opts.limits, ok_codes=(0, 1, 2))
    return json.loads(res.stdout)


_FUNC_LINE = re.compile(r"^0x([0-9a-f]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$")
_SECTION_LINE = re.compile(r"^(\S+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)$")


def _code(tools: Tools, path: Path, opts: Options) -> dict[str, Any]:
    funcs = []
    for line in run(tools.x64dis, ["funcs", str(path)], opts.limits).stdout.splitlines():
        m = _FUNC_LINE.match(line.strip())
        if m:
            funcs.append({
                "address": "0x" + m.group(1),
                "blocks": int(m.group(2)),
                "instructions": int(m.group(3)),
                "edges": int(m.group(4)),
                "complexity": int(m.group(5)),
                "name": m.group(6),
            })
    sections = []
    for line in run(tools.x64dis, ["sections", str(path)], opts.limits).stdout.splitlines():
        m = _SECTION_LINE.match(line.strip())
        if m:
            sections.append({"name": m.group(1), "address": "0x" + m.group(2), "size": int(m.group(4), 16), "flags": m.group(5)})
    top = sorted(funcs, key=lambda f: (-f["complexity"], -f["instructions"]))[: opts.max_functions]
    return {
        "functions": len(funcs),
        "instructions": sum(f["instructions"] for f in funcs),
        "named": sum(1 for f in funcs if not f["name"].startswith("sub_")),
        "most_complex": top,
        "sections": sections,
    }


@lru_cache(maxsize=4)
def _compiled_rules(directory: str):
    import yara   # optional dependency

    files = {p.stem: str(p) for p in sorted(Path(directory).glob("*.yar"))}
    if not files:
        raise ToolError(f"no .yar files in {directory}")
    return yara.compile(filepaths=files)


def _rules(path: Path, opts: Options) -> list[dict[str, Any]]:
    try:
        rules = _compiled_rules(opts.yara_rules)
    except ImportError as e:
        raise ToolError("yara-python is not installed") from e
    except Exception as e:   # yara.Error and friends: bad rule files
        raise ToolError(f"YARA rules: {e}") from e
    out = []
    for m in rules.match(str(path), timeout=int(opts.limits.timeout)):
        out.append({
            "rule": m.rule,
            "namespace": m.namespace,
            "description": m.meta.get("description", ""),
            "attack": m.meta.get("mitre_attack", ""),
            "strings": sorted({s.identifier for s in m.strings})[:20],
        })
    return out


def _dynamic(tools: Tools, path: Path, opts: Options) -> dict[str, Any]:
    args = ["--json", "--max", str(opts.max_instructions)]
    if opts.shellcode:
        args += ["--raw", "--base", hex(opts.base)]
        if opts.shellcode == "windows":
            args.append("--windows")
    report = json.loads(run(tools.x64emu, [*args, str(path)], opts.limits).stdout)
    report.pop("input", None)   # the server-side temporary path
    for layer in report.get("layers", []):
        layer.pop("bytes", None)
    return report


def _is_x86_64(root: dict[str, Any]) -> bool:
    # PE files carry the machine in info, ELF files in the description
    text = f"{root.get('info', {}).get('machine', '')} {root.get('description', '')}".lower()
    return "x86-64" in text


def _emulate_target(static: dict[str, Any]) -> bool:
    root = static.get("root", {})
    kind = root.get("type")
    if not _is_x86_64(root):
        return False
    if kind == "pe":
        return "dll" not in root.get("description", "").lower()
    if kind == "elf":
        info = root.get("info", {})
        return info.get("linking") == "static" or (not info.get("interpreter") and "executable" in root.get("description", ""))
    return False


def _disassemble_target(static: dict[str, Any]) -> bool:
    root = static.get("root", {})
    return root.get("type") in ("pe", "elf") and _is_x86_64(root)


def walk(node: dict[str, Any], path: str | None = None):
    """Yields (path, node) for a filescope object and everything nested in it. The root's path
    is empty; nested objects get "outer/inner" paths."""
    here = "" if path is None else f"{path}/{node.get('name', '')}".lstrip("/")
    yield here, node
    for child in node.get("children", []):
        yield from walk(child, here)


def indicators(static: dict[str, Any] | None) -> list[dict[str, str]]:
    """Indicators from every nested object, without duplicates, in discovery order."""
    seen: set[tuple[str, str]] = set()
    out = []
    for where, node in walk((static or {}).get("root", {})):
        for i in node.get("indicators", []):
            key = (i.get("kind", ""), i.get("value", ""))
            if key not in seen:
                seen.add(key)
                out.append({"kind": key[0], "value": key[1], "where": where})
    return out


def score(static: dict[str, Any] | None, dynamic: dict[str, Any] | None, rules: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    reasons: list[dict[str, Any]] = []
    total = 0
    for m in rules or []:
        points = next((v for k, v in YARA_POINTS.items() if m["rule"].startswith(k)), 15)
        total += points
        reasons.append({"source": "yara", "severity": "high" if points >= 25 else "medium",
                        "message": f"{m['rule']}: {m['description']}"})
    if static:
        total += int(static.get("score", 0))
        for where, node in walk(static.get("root", {})):
            for f in node.get("findings", []):
                if f.get("severity") in ("medium", "high", "critical"):
                    message = f["message"] + (f" ({where})" if where else "")
                    reasons.append({"source": "static", "severity": f["severity"], "message": message})
    if dynamic:
        used: set[str] = set()
        for line in dynamic.get("behavior", []):
            for pattern, points, severity in BEHAVIOR_RULES:
                if re.search(pattern, line):
                    if pattern not in used:
                        used.add(pattern)
                        total += points
                    reasons.append({"source": "emulation", "severity": severity, "message": line})
                    break
    total = min(total, 100)
    return {"score": total, "label": label(total), "reasons": reasons}


def analyze(path: str | Path, tools: Tools | None = None, opts: Options | None = None, name: str | None = None) -> dict[str, Any]:
    path = Path(path)
    tools = tools or Tools.discover()
    opts = opts or Options()
    started = time.monotonic()
    report: dict[str, Any] = {
        "name": name or path.name,
        "size": path.stat().st_size,
        "sha256": _sha256(path),
        "triage_version": __version__,
        "errors": {},
    }

    static = None
    try:
        static = _static(tools, path, opts)
    except (ToolError, json.JSONDecodeError) as e:
        report["errors"]["static"] = str(e)
    report["static"] = static

    report["rules"] = None
    if opts.yara_rules:
        try:
            report["rules"] = _rules(path, opts)
        except ToolError as e:
            report["errors"]["rules"] = str(e)

    report["code"] = None
    if static and _disassemble_target(static):
        try:
            report["code"] = _code(tools, path, opts)
        except ToolError as e:
            report["errors"]["code"] = str(e)

    report["dynamic"] = None
    if opts.shellcode or (static and _emulate_target(static)):
        try:
            report["dynamic"] = _dynamic(tools, path, opts)
        except (ToolError, json.JSONDecodeError) as e:
            report["errors"]["dynamic"] = str(e)

    report["indicators"] = indicators(static)
    report["verdict"] = score(static, report["dynamic"], report["rules"])
    report["seconds"] = round(time.monotonic() - started, 3)
    return report
