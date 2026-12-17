"""Development authentication tests."""
from fastapi.testclient import TestClient
from core.main import app


def test_dev_mode_requires_explicit_opt_in(monkeypatch):
    monkeypatch.delenv("ROSE_DEV_NO_AUTH", raising=False)
    monkeypatch.delenv("ROSE_AI_TOKEN", raising=False)
    with TestClient(app) as client:
        assert client.get("/tools").status_code == 503
        assert client.get("/health").json()["dev_no_auth"] is False


def test_dev_mode_loopback(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH", "true")
    monkeypatch.delenv("ROSE_AI_TOKEN", raising=False)
    with TestClient(app, client=("127.0.0.1", 54321)) as client:
        assert client.get("/tools").status_code == 200
        assert client.get("/health").json()["dev_no_auth"] is True
    with TestClient(app, client=("192.168.1.5", 54321)) as client:
        assert client.get("/tools").status_code == 503
