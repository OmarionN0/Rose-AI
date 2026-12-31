from fastapi.testclient import TestClient
from core.main import app
from core.permissions import Decision, evaluate

client = TestClient(app)
TOKEN = "synthetic-test-only-" + "a" * 40
HEADERS = {"Authorization": "Bearer " + TOKEN}


def test_health_is_local_mode():
    assert client.get("/health").json()["mode"] == "local_only"


def test_auth_fails_closed(monkeypatch):
    monkeypatch.delenv("ROSE_AI_TOKEN", raising=False)
    assert client.get("/tools", headers=HEADERS).status_code == 503
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    assert client.get("/tools").status_code == 401
    assert client.get("/tools", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_permissions_and_nonexecution(monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    for tool, expected in [("research.search", "allow"), ("email.send", "approval_required"), ("jobs.submit", "approval_required"), ("soc.admin", "deny"), ("system.execute", "deny"), ("unknown.tool", "deny")]:
        response = client.post("/plan", headers=HEADERS, json={"tool": tool, "intent": "synthetic test"})
        assert response.status_code == 200
        assert response.json()["decision"] == expected
        assert response.json()["executed"] is False


def test_unknown_tools_denied():
    assert evaluate("soc.read_summary") == Decision.DENY
    assert evaluate("__import__") == Decision.DENY
