"""Kali Security Lab tests; never invoke real Nmap or WSL."""
import subprocess
from fastapi.testclient import TestClient
from core.main import app
from core import kali_runner, soc

TOKEN = "kali-test-token-123456789012345678901"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
XML = """<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port></ports></host></nmaprun>"""


def test_scope_and_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setattr(soc, "DB", tmp_path / "soc.sqlite")
    monkeypatch.delenv("ROSE_KALI_ALLOWED_CIDRS", raising=False)
    with TestClient(app) as client:
        assert client.get("/soc/kali/history").status_code == 401
        assert client.post("/soc/kali/scan", json={"target": "8.8.8.8"}, headers=AUTH).status_code == 403
        assert client.post("/soc/kali/scan", json={"target": "example.com"}, headers=AUTH).status_code == 422
        assert client.get("/soc/kali/history", headers=AUTH).json()["scans"] == []


def test_scans_and_history(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setenv("ROSE_KALI_ALLOWED_CIDRS", "192.168.56.0/24")
    monkeypatch.setattr(soc, "DB", tmp_path / "soc.sqlite")
    calls = []
    def fake_execute(args, timeout=kali_runner.TIMEOUT):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout=XML, stderr="")
    monkeypatch.setattr(kali_runner, "execute", fake_execute)
    with TestClient(app) as client:
        result = client.post("/soc/kali/scan", json={"target": "192.168.56.5"}, headers=AUTH)
        assert result.status_code == 200, result.text
        assert result.json()["ports"][0]["service"] == "ssh"
        assert calls[0][-1] == "192.168.56.5"
        scans = client.get("/soc/kali/history", headers=AUTH).json()["scans"]
        assert scans[0]["ports"][0]["port"] == 22
        assert client.post("/soc/kali/scan", json={"target": "192.168.57.5"}, headers=AUTH).status_code == 403
