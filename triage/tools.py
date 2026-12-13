"""Locating and running the analysis tools (filescope, x64dis, x64emu) safely.

Every tool runs as a separate process with an argument list (never a shell), a wall-clock
timeout and resource limits, so a malformed sample can at worst make one tool fail.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

TOOL_NAMES = ("filescope", "x64dis", "x64emu")


class ToolError(RuntimeError):
    """A tool is missing, timed out or failed."""


@dataclass(frozen=True)
class Limits:
    timeout: float = 60.0                # wall clock, seconds
    cpu_seconds: int = 60
    memory_bytes: int = 2 << 30          # address space
    output_bytes: int = 16 << 20         # stdout kept for parsing


@dataclass(frozen=True)
class Tools:
    filescope: str | None
    x64dis: str | None
    x64emu: str | None

    @classmethod
    def discover(cls, search: list[Path] | None = None) -> "Tools":
        """TRIAGE_<TOOL> environment variables first, then the given directories, then PATH."""
        found: dict[str, str | None] = {}
        for name in TOOL_NAMES:
            env = os.environ.get(f"TRIAGE_{name.upper()}")
            if env and os.access(env, os.X_OK):
                found[name] = env
                continue
            path = None
            for d in search or []:
                candidate = Path(d) / name
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    path = str(candidate)
                    break
            found[name] = path or shutil.which(name)
        return cls(**found)

    def missing(self) -> list[str]:
        return [n for n in TOOL_NAMES if getattr(self, n) is None]


def _limit_args(limits: Limits) -> list[str]:
    """Resource limits through util-linux prlimit(1).

    preexec_fn is not safe in a multi-threaded process such as the web service, so limits are
    applied by a tiny wrapper process instead.
    """
    prlimit = shutil.which("prlimit")
    if prlimit is None:
        return []
    return [
        prlimit,
        f"--cpu={limits.cpu_seconds}",
        f"--as={limits.memory_bytes}",
        "--core=0",
        "--nofile=64",
        f"--fsize={64 << 20}",
        "--",
    ]


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str


def run(binary: str | None, args: list[str], limits: Limits = Limits(), ok_codes: tuple[int, ...] = (0,)) -> Result:
    if binary is None:
        raise ToolError("tool not installed")
    try:
        proc = subprocess.run(
            [*_limit_args(limits), binary, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=limits.timeout,
            start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{Path(binary).name} timed out after {limits.timeout:.0f} s") from e
    except OSError as e:
        raise ToolError(f"{Path(binary).name}: {e}") from e
    out = proc.stdout[: limits.output_bytes].decode("utf-8", "replace")
    err = proc.stderr[:65536].decode("utf-8", "replace")
    if proc.returncode not in ok_codes:
        message = err.strip().splitlines()[-1] if err.strip() else f"exit status {proc.returncode}"
        raise ToolError(message)
    return Result(proc.returncode, out, err)
