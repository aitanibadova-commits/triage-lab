"""Command line: triage [--json] [--shellcode linux|windows] FILE..."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .pipeline import MALICIOUS, SUSPICIOUS, Options, analyze
from .tools import Tools


def _color(enabled: bool, code: str) -> str:
    return f"\033[{code}m" if enabled else ""


def render_text(r: dict[str, Any], color: bool = False) -> str:
    v = r["verdict"]
    shade = "1;31" if v["score"] >= MALICIOUS else "1;33" if v["score"] >= SUSPICIOUS else "1;32"
    reset = _color(color, "0")
    out = [f"{r['name']}  ({r['size']:,} bytes)", f"sha256  {r['sha256']}"]
    static = r.get("static")
    if static:
        root = static["root"]
        out.append(f"type    {root.get('description', root.get('type'))}")
    out.append(f"verdict {_color(color, shade)}{v['label']}{reset} (score {v['score']}/100)")

    if v["reasons"]:
        out.append("\nwhy:")
        for reason in v["reasons"]:
            out.append(f"  [{reason['source']}/{reason['severity']}] {reason['message']}")

    if r.get("indicators"):
        out.append("\nindicators:")
        for i in r["indicators"][:40]:
            where = f"  ({i['where']})" if i.get("where") else ""
            out.append(f"  {i['kind']:<10} {i['value'][:160]}{where}")

    if r.get("rules"):
        out.append("\nYARA:")
        for m in r["rules"]:
            out.append(f"  {m['rule']}  ({m['attack']})")

    code = r.get("code")
    if code:
        out.append(f"\ncode: {code['functions']} functions, {code['instructions']:,} instructions, {code['named']} named")
        for f in code["most_complex"][:8]:
            out.append(f"  {f['address']:<18} cc {f['complexity']:<4} {f['instructions']:>6} insns  {f['name']}")

    dyn = r.get("dynamic")
    if dyn:
        stop = dyn.get("stop", {})
        out.append(f"\nemulation: {stop.get('reason')} {stop.get('detail', '')} after {dyn.get('instructions', 0):,} instructions")
        for call in dyn.get("syscalls", [])[:40]:
            tag = f"[{call['tag']}] " if call.get("tag") and call["tag"] != "io" else ""
            out.append(f"  {call['name']:<32} {tag}{call.get('detail', '')}")
        if dyn.get("layers"):
            out.append(f"  {len(dyn['layers'])} code layer(s) generated at run time")
        if dyn.get("stdout"):
            out.append(f"  stdout: {dyn['stdout'][:200]!r}")

    for stage, message in r.get("errors", {}).items():
        out.append(f"\n{stage} analysis failed: {message}")
    out.append(f"\n({r['seconds']} s)")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="triage", description="Static analysis, disassembly and emulation of a suspicious file in one report.")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--json", action="store_true", help="machine-readable report")
    ap.add_argument("--shellcode", choices=["linux", "windows"], help="emulate the input as raw x86-64 code")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x400000, help="load address for --shellcode (default 0x400000)")
    ap.add_argument("--max-instructions", type=int, default=5_000_000)
    ap.add_argument("--tools", type=Path, action="append", help="directory with filescope, x64dis and x64emu")
    ap.add_argument("--yara", metavar="DIR", default=os.environ.get("TRIAGE_YARA_RULES"),
                    help="directory of .yar files to match (default: $TRIAGE_YARA_RULES)")
    args = ap.parse_args(argv)

    tools = Tools.discover(args.tools)
    if missing := tools.missing():
        print(f"triage: not found: {', '.join(missing)} (set TRIAGE_<TOOL> or put them on PATH)", file=sys.stderr)
        if "filescope" in missing:
            return 3
    opts = Options(shellcode=args.shellcode, base=args.base, max_instructions=args.max_instructions, yara_rules=args.yara)

    worst = 0
    reports = []
    for f in args.files:
        if not f.is_file():
            print(f"triage: {f}: not a file", file=sys.stderr)
            worst = max(worst, 3)
            continue
        r = analyze(f, tools, opts)
        reports.append(r)
        s = r["verdict"]["score"]
        worst = max(worst, 2 if s >= MALICIOUS else 1 if s >= SUSPICIOUS else 0)
        if not args.json:
            print(render_text(r, color=sys.stdout.isatty()))
            if len(args.files) > 1:
                print("-" * 72)
    if args.json:
        print(json.dumps(reports[0] if len(reports) == 1 else reports, indent=2))
    return worst


if __name__ == "__main__":
    sys.exit(main())
