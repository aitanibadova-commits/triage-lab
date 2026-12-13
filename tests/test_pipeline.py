from __future__ import annotations

import json

import pytest

from triage import cli
from triage.pipeline import Options, analyze, label, score


def test_label_thresholds():
    assert label(0) == "no known-bad indicators"
    assert label(19) == "no known-bad indicators"
    assert label(20) == "suspicious"
    assert label(60) == "likely malicious"


def test_behavior_rules_count_once():
    dyn = {"behavior": ["network: connect 1.2.3.4:80", "network: connect 1.2.3.4:81", "tries to execute: /bin/sh"]}
    v = score({"score": 0, "root": {}}, dyn)
    assert v["score"] == 15 + 20
    assert len(v["reasons"]) == 3


def test_score_is_capped():
    dyn = {"behavior": ["redirects stdin/stdout/stderr to a socket (reverse shell pattern)", "process injection API: x",
                        "installs a service: x", "direct system calls that bypass API monitoring"]}
    assert score({"score": 50, "root": {}}, dyn)["score"] == 100


def test_plain_text_is_clean(tools, samples):
    r = analyze(samples["text"], tools)
    assert r["verdict"]["label"] == "no known-bad indicators"
    assert r["code"] is None and r["dynamic"] is None
    assert r["errors"] == {}


def test_encoded_powershell_in_zip(tools, samples):
    r = analyze(samples["zip"], tools)
    assert r["verdict"]["score"] >= 20
    root = r["static"]["root"]
    assert root["type"] == "zip"
    assert any("example.com/a.ps1" in i["value"] for i in r["indicators"])
    assert any("encoded command" in x["message"] and "invoice.bat" in x["message"] for x in r["verdict"]["reasons"])


def test_shellcode_is_emulated_only_on_request(tools, samples):
    assert analyze(samples["shellcode"], tools)["dynamic"] is None
    r = analyze(samples["shellcode"], tools, Options(shellcode="linux"))
    assert r["dynamic"]["stdout"] == "hi"
    assert r["dynamic"]["stop"]["exit_code"] == 3
    assert "input" not in r["dynamic"]


def test_packed_shellcode_layer_raises_score(tools, samples):
    r = analyze(samples["packed"], tools, Options(shellcode="linux"))
    assert r["dynamic"]["stdout"] == "hi"
    assert len(r["dynamic"]["layers"]) == 1
    assert r["verdict"]["label"] == "suspicious"
    assert any(x["source"] == "emulation" for x in r["verdict"]["reasons"])


def test_static_elf_is_disassembled_and_emulated(tools, samples):
    if "elf" not in samples:
        pytest.skip("gcc not available")
    r = analyze(samples["elf"], tools)
    assert r["code"]["functions"] >= 1
    assert any(f["name"] == "_start" for f in r["code"]["most_complex"])
    assert r["dynamic"]["stdout"] == "static\n"
    assert r["dynamic"]["stop"]["exit_code"] == 5


def test_dynamic_elf_is_not_emulated(tools):
    import shutil
    ls = shutil.which("ls")
    r = analyze(ls, tools, Options(max_functions=3))
    assert r["dynamic"] is None
    assert r["code"]["functions"] > 10
    assert len(r["code"]["most_complex"]) == 3


def test_windows_pe(tools, samples):
    if "pe" not in samples:
        pytest.skip("MinGW-w64 not available")
    r = analyze(samples["pe"], tools)
    assert r["dynamic"]["stdout"] == "done\n"
    names = [c["name"] for c in r["dynamic"]["syscalls"]]
    assert "advapi32!RegSetValueExA" in names and "kernel32!WinExec" in names
    assert r["verdict"]["score"] >= 50
    assert any("autostart" in x["message"] for x in r["verdict"]["reasons"])


def test_cli_exit_status_and_json(tools, samples, capsys):
    assert cli.main([str(samples["text"])]) == 0
    assert "no known-bad indicators" in capsys.readouterr().out
    assert cli.main(["--json", "--shellcode", "linux", str(samples["packed"])]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["dynamic"]["stdout"] == "hi"
    assert cli.main(["/nonexistent/file"]) == 3


def test_yara_stage(tools, samples, tmp_path):
    pytest.importorskip("yara")
    (tmp_path / "test.yar").write_text(
        'rule Script_Test_Encoded { meta: description = "test" mitre_attack = "T1027" '
        'strings: $a = "EncodedCommand" nocase condition: $a }')
    r = analyze(samples["script"], tools, Options(yara_rules=str(tmp_path)))
    assert [m["rule"] for m in r["rules"]] == ["Script_Test_Encoded"]
    assert any(x["source"] == "yara" for x in r["verdict"]["reasons"])
    clean = analyze(samples["text"], tools, Options(yara_rules=str(tmp_path)))
    assert clean["rules"] == []
    broken = analyze(samples["text"], tools, Options(yara_rules=str(tmp_path / "missing")))
    assert "rules" in broken["errors"]


def test_detection_rules_repository(tools, samples):
    """With TRIAGE_YARA_RULES pointing at detection-rules/yara, the packed shellcode is caught."""
    import os
    rules = os.environ.get("TRIAGE_YARA_RULES")
    if not rules:
        pytest.skip("TRIAGE_YARA_RULES not set")
    pytest.importorskip("yara")
    r = analyze(samples["packed"], tools, Options(shellcode="linux", yara_rules=rules))
    assert "Shellcode_x64_XOR_Decoder_Loop" in [m["rule"] for m in r["rules"]]
