from fastapi.testclient import TestClient
from core import approvals
from core.main import app

TOKEN = "synthetic-test-only-" + "a" * 40
HEADERS = {"Authorization": "Bearer " + TOKEN}


def test_approval_queue_no_execution(monkeypatch, tmp_path):
    monkeypatch.setattr(approvals, "DB", tmp_path / "approvals.sqlite3")
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    client = TestClient(app)
    created = client.post("/approvals", headers=HEADERS, json={"tool": "email.send", "payload": {"to": "example@example.invalid", "subject": "Test"}})
    assert created.status_code == 201
    item = created.json()
    assert item["status"] == "pending" and item["executed"] is False
    assert client.get("/approvals", headers=HEADERS).json()[0]["id"] == item["id"]
    wrong = client.post(f"/approvals/{item['id']}/decision", headers=HEADERS, json={"digest": "0"*64, "approve": True})
    assert wrong.status_code == 409
    ok = client.post(f"/approvals/{item['id']}/decision", headers=HEADERS, json={"digest": item["digest"], "approve": True})
    assert ok.status_code == 200 and ok.json()["executed"] is False
    assert client.post(f"/approvals/{item['id']}/decision", headers=HEADERS, json={"digest": item["digest"], "approve": True}).status_code == 409
    with approvals.connect() as db:
        assert [r[0] for r in db.execute("SELECT action FROM audit ORDER BY id")] == ["created", "approved"]


def test_denied_tool_cannot_queue(monkeypatch, tmp_path):
    monkeypatch.setattr(approvals, "DB", tmp_path / "approvals.sqlite3")
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    client = TestClient(app)
    assert client.post("/approvals", headers=HEADERS, json={"tool": "soc.admin", "payload": {"x": 1}}).status_code == 400
    assert client.post("/approvals", json={"tool": "email.send", "payload": {"x": 1}}).status_code == 401
