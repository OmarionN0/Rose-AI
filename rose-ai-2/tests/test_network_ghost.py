"""Passive network and ghost detection regression tests."""
from unittest.mock import patch
from fastapi.testclient import TestClient
from core.main import app
from core.ghost_detection import assess


def test_ghost_identity_changes_are_not_verdicts():
    rows = [
        ("192.168.56.10", "AA:BB:CC:DD:EE:01", "host", 1, 2, 2, "", 0),
        ("192.168.56.10", "AA:BB:CC:DD:EE:02", "host", 3, 4, 1, "", 0),
        ("192.168.56.11", "AA:BB:CC:DD:EE:01", "host", 5, 6, 1, "", 1),
    ]
    result = assess(rows)
    assert result["unrecognized_count"] == 2
    assert {f["kind"] for f in result["findings"]} == {"ip_identity_change", "mac_multiple_addresses"}
    assert "not proof" in result["note"]


def test_network_endpoint_requires_auth(monkeypatch):
    monkeypatch.delenv("ROSE_DEV_NO_AUTH", raising=False)
    monkeypatch.delenv("ROSE_AI_TOKEN", raising=False)
    with TestClient(app) as client:
        assert client.get("/soc/network/local").status_code == 503
        assert client.get("/soc/ghost/assessment").status_code == 503


def test_local_discovery_never_probes(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH", "true")
    with patch("core.network_discovery.subprocess.run") as run:
        run.side_effect = [
            type("P", (), {"returncode": 0, "stdout": '[{"ifname":"eth0","operstate":"UP","addr_info":[{"local":"192.168.56.5","prefixlen":24}]}]'})(),
            type("P", (), {"returncode": 0, "stdout": '[{"gateway":"192.168.56.1","dev":"eth0"}]'})(),
        ]
        with TestClient(app, client=("127.0.0.1", 12345)) as client:
            result = client.get("/soc/network/local")
            assert result.status_code == 200
            data = result.json()
            assert data["active_probe"] is False
            assert data["interfaces"][0]["addresses"][0]["network"] == "192.168.56.0/24"
        assert [call.args[0][:3] for call in run.call_args_list] == [
            ["ip", "-j", "address"], ["ip", "-j", "route"]]


def test_remote_client_refused_without_token(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH", "true")
    monkeypatch.delenv("ROSE_AI_TOKEN", raising=False)
    with TestClient(app, client=("192.168.56.20", 12345)) as client:
        assert client.get("/soc/network/local").status_code == 503
