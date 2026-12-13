<div align="center">

# triage-lab

**One report for a suspicious file: static analysis, disassembly and emulation, as a CLI and a web service.**

[![CI](https://github.com/aitanibadova-commits/triage-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/aitanibadova-commits/triage-lab/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%E2%80%933.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-service-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/docker-read--only%20container-2496ED?logo=docker&logoColor=white)
![license](https://img.shields.io/badge/license-MIT-blue)

<img src="docs/report.png" width="820" alt="Report page for a Windows test executable">

</div>

---

triage-lab connects three tools from this account into one pipeline. Each tool covers a different
part of the analysis.

| Stage | Tool | What it adds |
|---|---|---|
| **1. Static** | [filescope](https://github.com/aitanibadova-commits/filescope) | File type and hashes. Unpacks archives, OLE documents, VBA macros, PDF streams and encoded command lines, recursively. Findings and indicators (URLs, IPs, registry keys, commands). |
| **+ Rules** | [detection-rules](https://github.com/aitanibadova-commits/detection-rules) | Optional YARA stage: any directory of `.yar` files. The Docker image includes the detection-rules set. |
| **2. Code** | [x64dis](https://github.com/aitanibadova-commits/x64dis) | Function discovery and control-flow statistics for x86-64 ELF and PE files. The most complex functions are listed first, as a starting point for reversing. |
| **3. Dynamic** | [x64emu](https://github.com/aitanibadova-commits/x64emu) | Emulated execution of Windows PE files, static ELF files and raw shellcode. Every system call and API call is recorded and refused, and code decoded at run time is captured. |

**Score.** The verdict adds YARA matches and weighted emulator behaviors to the
filescope score. For example,
persistence is worth 35, process injection 40 and a reverse shell 45. Each rule counts once per
sample. Every point is backed by a line in the report's "why" list.

**Safety.** No stage runs the sample natively:

- filescope only parses;
- x64dis only decodes;
- x64emu interprets each instruction and never forwards a system call.

The tools still parse hostile input, so each one runs as a separate process with a timeout and
`prlimit` limits on CPU, memory, file size and open files.

## Web service

```sh
docker compose up --build        # http://127.0.0.1:8000
```

The image builds the three tools as static binaries from tagged releases. The service runs as a
non-root user in a read-only container, with all capabilities dropped and memory and process
limits set.

| Endpoint | |
|---|---|
| `GET /` | Upload form and recent reports |
| `POST /analyze` | Form upload; redirects to the report page |
| `POST /api/analyze` | Multipart `file` (and optional `shellcode=linux\|windows`); returns the JSON report |
| `GET /reports/{id}`, `GET /api/reports/{id}` | A stored report as a page or as JSON. `id` is the SHA-256, plus `-linux`/`-windows` for shellcode runs. |
| `GET /healthz` | Tool availability |
| `GET /api/docs` | OpenAPI |

```sh
curl -s -F file=@sample.exe http://127.0.0.1:8000/api/analyze | jq .verdict
curl -s -F file=@payload.bin -F shellcode=windows http://127.0.0.1:8000/api/analyze | jq .dynamic.behavior
```

| Variable | Default | |
|---|---|---|
| `TRIAGE_TOKEN` | — | If set, uploads need `Authorization: Bearer <token>` or the form's token field |
| `TRIAGE_MAX_UPLOAD` | 32 MiB | Upload limit; larger uploads get 413 while streaming |
| `TRIAGE_WORKERS` | 2 | Concurrent analyses |
| `TRIAGE_DATA` | `./data` | Where JSON reports are kept |
| `TRIAGE_YARA_RULES` | — (image: detection-rules) | Directory of `.yar` files for the YARA stage |
| `TRIAGE_FILESCOPE`, `TRIAGE_X64DIS`, `TRIAGE_X64EMU` | `PATH` | Tool locations |

**Hardening.**

- Uploads go to a private temporary directory and are deleted after analysis.
- Every string from a sample is HTML-escaped. The pages use no JavaScript and are served with a
  strict Content-Security-Policy (`default-src 'none'`).
- Report ids are validated against a SHA-256 pattern before any file access.
- Tokens are compared in constant time.

<img src="docs/emulation.png" width="820" alt="Emulation section of a report">

## Command line

<img src="docs/demo.gif" width="820" alt="triage on XOR-packed shellcode: YARA match, emulation, decoded layer">

```sh
pip install .                    # the CLI has no dependencies; ".[web]" adds the service
triage sample.exe
triage --json invoice.zip
triage --shellcode windows payload.bin
triage --yara ../detection-rules/yara dropper.bat      # needs ".[yara]"
```

```
$ triage invoice.zip
invoice.zip  (389 bytes)
type    ZIP archive
verdict likely malicious (score 94/100)

why:
  [static/medium] contains an executable or script file type
  [static/medium] hidden / non-interactive PowerShell invocation (invoice.bat)
  [static/high] PowerShell with an encoded command line (invoice.bat)
  [static/high] downloads code from the network and executes it (invoice.bat/decoded -EncodedCommand)

indicators:
  command    powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4A…
  url        http://example.com/a.ps1  (invoice.bat/decoded -EncodedCommand)
```

The exit status follows filescope's convention, which makes the CLI usable as a gate in scripts:

| Status | Meaning |
|---|---|
| 0 | no known-bad indicators |
| 1 | suspicious |
| 2 | likely malicious |
| 3 | error |

## Tests

```sh
pip install ".[test]"
TRIAGE_TOOLS=/path/to/bin pytest
```

Test samples are generated during the run, and every value in them is harmless:

- an encoded PowerShell command in a ZIP file;
- XOR-packed shellcode;
- a static ELF built with GCC;
- a Windows executable built with MinGW-w64 that writes a `Run` key.

The web tests cover:

- HTML escaping of hostile file names and content;
- upload limits;
- path traversal in report ids;
- the token.

CI builds the three tools from their release tags, runs the tests on Python 3.10 and 3.13,
builds the Docker image and smoke-tests it.

## License

MIT
