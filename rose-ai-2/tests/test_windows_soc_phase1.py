"""Regression tests for authenticated Windows SOC ingestion and baseline persistence."""
import time

from fastapi.testclient import TestClient

from core import soc
from core.main import app

TOKEN = "phase1-local-test-token-0123456789abcdef"
HEADERS = {"Authorization": "Bearer " + TOKEN}


def snapshot(remote="8.8.8.8", neighbors=None):
    return {
        "hostname": "TEST-WINDOWS",
        "collected_at": time.time(),
        "connections": [{
            "protocol": "tcp", "local_address": "192.168.1.10",
            "local_port": 50001, "remote_address": remote,
            "remote_port": 443, "state": "Established", "pid": 100,
            "process_name": "test.exe", "remote_hostname": "dns.example",
        }],
        "neighbors": neighbors if neighbors is not None else [{
            "address": "192.168.1.1", "mac_address": "AA-BB-CC-DD-EE-FF",
            "hostname": "router.local", "interface_index": 4,
        }],
    }


def test_snapshot_inventory_and_history(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setattr(soc, "DB", tmp_path / "soc.sqlite3")
    with TestClient(app) as client:
        first = client.post("/soc/windows/snapshot", json=snapshot(), headers=HEADERS)
        assert first.status_code == 201, first.text
        assert client.get("/soc/windows/anomalies", headers=HEADERS).json()["observations"] == []
        assert len(client.get("/soc/windows/devices", headers=HEADERS).json()["devices"]) == 1
        assert client.get("/soc/windows/latest", headers=HEADERS).json()["connections"][0]["remote_hostname"] == "dns.example"
        assert client.post("/soc/windows/snapshot", json=snapshot(), headers=HEADERS).status_code == 201
        assert client.get("/soc/windows/devices", headers=HEADERS).json()["devices"][0]["observations"] == 2
        changed = snapshot(remote="1.1.1.1", neighbors=[{
            "address": "192.168.1.22", "mac_address": "11-22-33-44-55-66",
            "hostname": "", "interface_index": 4,
        }])
        assert client.post("/soc/windows/snapshot", json=changed, headers=HEADERS).status_code == 201
        observations = client.get("/soc/windows/anomalies", headers=HEADERS).json()["observations"]
        assert {o["kind"] for o in observations} == {"new_neighbor", "new_destination"}
        assert len(client.get("/soc/windows/history", headers=HEADERS).json()["snapshots"]) == 3


def test_invalid_neighbor_and_auth(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setattr(soc, "DB", tmp_path / "soc.sqlite3")
    with TestClient(app) as client:
        assert client.get("/soc/windows/devices").status_code == 401
        bad = snapshot(neighbors=[{
            "address": "8.8.8.8", "mac_address": "AA-BB-CC-DD-EE-FF",
            "interface_index": 4,
        }])
        response = client.post("/soc/windows/snapshot", json=bad, headers=HEADERS)
        assert response.status_code == 422
