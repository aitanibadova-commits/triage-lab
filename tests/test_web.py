from __future__ import annotations

import importlib

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tools, tmp_path, monkeypatch):
    monkeypatch.setenv("TRIAGE_DATA", str(tmp_path / "reports"))
    monkeypatch.setenv("TRIAGE_MAX_UPLOAD", "4096")
    monkeypatch.delenv("TRIAGE_TOKEN", raising=False)
    from triage import web
    web = importlib.reload(web)
    return TestClient(web.app)


def test_health_and_security_headers(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["missing_tools"] == []
    page = client.get("/")
    assert "Content-Security-Policy" in page.headers
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    assert "No reports yet" in page.text


def test_api_analyze_and_fetch(client, samples):
    with samples["zip"].open("rb") as f:
        r = client.post("/api/analyze", files={"file": ("invoice.zip", f)})
    assert r.status_code == 200
    report = r.json()
    assert report["verdict"]["label"] == "likely malicious"
    again = client.get(f"/api/reports/{report['id']}")
    assert again.json()["sha256"] == report["sha256"]
    page = client.get(f"/reports/{report['id']}")
    assert page.status_code == 200 and "invoice.bat" in page.text
    assert "invoice.zip" in client.get("/").text


def test_form_upload_redirects_to_report(client, samples):
    with samples["packed"].open("rb") as f:
        r = client.post("/analyze", files={"file": ("packed.bin", f)}, data={"shellcode": "linux"}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].endswith("-linux")
    page = client.get(r.headers["location"])
    assert "Code generated at run time" in page.text


def test_hostile_names_and_content_are_escaped(client, tmp_path):
    sample = tmp_path / "x"
    sample.write_text('<script>alert(1)</script> http://"><img src=x onerror=alert(1)>.example.com/\n')
    with sample.open("rb") as f:
        r = client.post("/api/analyze", files={"file": ("<b onclick=x>evil.txt", f)})
    page = client.get(f"/reports/{r.json()['id']}")
    assert "<b onclick" not in page.text and "&lt;b onclick=x&gt;evil.txt" in page.text
    assert "<script>" not in page.text and "<img" not in page.text


def test_limits_and_validation(client):
    assert client.post("/api/analyze", files={"file": ("big", b"A" * 5000)}).status_code == 413
    assert client.post("/api/analyze", files={"file": ("empty", b"")}).status_code == 400
    assert client.post("/api/analyze", files={"file": ("x", b"x")}, data={"shellcode": "macos"}).status_code == 400
    assert client.get("/api/reports/../../etc/passwd").status_code == 404
    assert client.get("/api/reports/" + "0" * 64).status_code == 404
    assert client.get("/reports/not-a-hash").status_code == 404


def test_token(tools, tmp_path, monkeypatch, samples):
    monkeypatch.setenv("TRIAGE_DATA", str(tmp_path / "reports"))
    monkeypatch.setenv("TRIAGE_TOKEN", "s3cret")
    from triage import web
    web = importlib.reload(web)
    c = TestClient(web.app)
    assert c.post("/api/analyze", files={"file": ("a", b"abc")}).status_code == 401
    assert c.post("/api/analyze", files={"file": ("a", b"abc")}, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert c.post("/api/analyze", files={"file": ("a", b"abc")}, headers={"Authorization": "Bearer s3cret"}).status_code == 200
    assert c.post("/analyze", files={"file": ("a", b"abc")}, data={"token": "s3cret"}, follow_redirects=False).status_code == 303
    monkeypatch.delenv("TRIAGE_TOKEN")
    importlib.reload(web)
