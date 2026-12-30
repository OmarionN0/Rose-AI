"""Command execution safety tests; no real commands are run."""
import subprocess
import pytest
from fastapi.testclient import TestClient
from fastapi import HTTPException
from core.main import app
from core import terminal

TOKEN = "terminal-test-token-123456789012345678901"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def test_unknown_and_mismatched_commands_fail_closed():
    with pytest.raises(HTTPException) as error:
        terminal.build_argv("linux.sockets;rm -rf /", "local")
    assert error.value.status_code == 403
    with pytest.raises(HTTPException):
        terminal.build_argv("windows.connections", "ubuntu")


def test_auth_and_fixed_command_execution(monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.delenv("ROSE_DEV_NO_AUTH", raising=False)
    calls = []
    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")
    monkeypatch.setattr(terminal.subprocess, "run", fake_run)
    with TestClient(app) as client:
        assert client.get("/terminal/commands").status_code == 401
        assert client.get("/terminal/commands", headers=AUTH).status_code == 200
        assert client.post("/terminal/run", headers=AUTH,
                           json={"command_id": "not.allowed", "environment": "local"}).status_code == 403
        if terminal.os.name != "nt":
            response = client.post("/terminal/run", headers=AUTH,
                                   json={"command_id": "linux.uptime", "environment": "local"})
            assert response.status_code == 200
            assert response.json()["stdout"] == "ok"
            assert calls[0][0] == ["uptime"]
            assert calls[0][1]["timeout"] == 10
            assert calls[0][1]["stdin"] == subprocess.DEVNULL
