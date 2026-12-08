from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from qorgan.api import create_app
from qorgan.config import Settings


@pytest.fixture
def client():
    return TestClient(create_app(Settings(max_file_bytes=2 * 1024 * 1024)))


def _wait(client, sid):
    for _ in range(200):
        r = client.get(f"/api/scans/{sid}").json()
        if r["status"] != "running":
            return r
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_health(client):
    h = client.get("/api/health").json()
    assert h["status"] == "ok" and h["ai"] == "offline"


def test_upload_report_chat_delete(client, threats):
    s = threats["накладная_14.pdf.exe"]
    res = client.post("/api/scans", files={"file": (s.name, s.data)})
    assert res.status_code == 202
    sid = res.json()["scan_id"]
    rep = _wait(client, sid)
    assert rep["verdict"]["level"] == "malicious"
    assert rep["ai"]["citations"]
    assert rep["log"] and rep["log"][-1]["level"] == "verdict"
    chat = client.post(f"/api/scans/{sid}/chat", json={"question": "Куда отправляет данные?"}).json()
    assert "telegram" in chat["text"].lower()
    assert client.delete(f"/api/scans/{sid}").status_code == 204
    assert client.get(f"/api/scans/{sid}").status_code == 404


def test_sse_stream_ends_with_done(client, threats):
    s = threats["eicar.com"]
    sid = client.post("/api/scans", files={"file": (s.name, s.data)}).json()["scan_id"]
    _wait(client, sid)
    with client.stream("GET", f"/api/scans/{sid}/events") as r:
        body = "".join(r.iter_text())
    assert "event: log" in body and "event: done" in body


def test_limits(client):
    assert client.post("/api/scans", files={"file": ("e.bin", b"")}).status_code == 400
    big = b"\0" * (2 * 1024 * 1024 + 1)
    assert client.post("/api/scans", files={"file": ("big.bin", big)}).status_code == 413
    assert client.get("/api/scans/nope").status_code == 404


def test_chat_validation(client, threats):
    s = threats["eicar.com"]
    sid = client.post("/api/scans", files={"file": (s.name, s.data)}).json()["scan_id"]
    _wait(client, sid)
    assert client.post(f"/api/scans/{sid}/chat", json={"question": ""}).status_code == 422
    assert client.post(f"/api/scans/{sid}/chat", json={"question": "x" * 1001}).status_code == 422
    bad_role = {"question": "q", "history": [{"role": "system", "content": "x"}]}
    assert client.post(f"/api/scans/{sid}/chat", json=bad_role).status_code == 422


def test_security_headers_and_pages(client):
    r = client.get("/")
    assert r.status_code == 200 and "QORGAN" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert client.get("/app").status_code == 200


def test_path_in_filename_is_stripped(client):
    sid = client.post("/api/scans", files={"file": ("../../etc/passwd", b"hello")}).json()["scan_id"]
    rep = _wait(client, sid)
    assert rep["file"]["name"] == "passwd"


def test_rules_endpoint(client):
    rules = client.get("/api/rules").json()
    assert any(r["id"] == "QRG-CRED-001" for r in rules)


@pytest.mark.parametrize(
    ("example_id", "level"),
    [("exe", "malicious"), ("locked", "incomplete"), ("doc", "clean")],
)
def test_examples_run_on_server(client, example_id, level):
    listed = {e["id"] for e in client.get("/api/examples").json()}
    assert example_id in listed
    res = client.post(f"/api/examples/{example_id}?lang=kk")
    assert res.status_code == 202
    rep = _wait(client, res.json()["scan_id"])
    assert rep["verdict"]["level"] == level


def test_unknown_example(client):
    assert client.post("/api/examples/nope").status_code == 404
