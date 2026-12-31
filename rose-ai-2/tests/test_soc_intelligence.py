"""SOC intelligence integration tests (isolated temporary SQLite)."""
import time
from fastapi.testclient import TestClient
from core import soc
from core.main import app

TOKEN = "soc-intelligence-test-token-1234567890123456"
H = {"Authorization": f"Bearer {TOKEN}"}


def test_device_label_alert_triage_and_analytics(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setattr(soc, "DB", tmp_path / "test.sqlite3")
    with TestClient(app) as client:
        data = {
            "hostname":"MSI-TEST","collected_at":time.time(),
            "connections":[{"protocol":"tcp","local_address":"192.168.1.2",
                "local_port":50000,"remote_address":"1.1.1.1","remote_port":443,
                "state":"Established","pid":12,"process_name":"browser.exe"}],
            "neighbors":[{"address":"192.168.1.1","mac_address":"AA-BB-CC-DD-EE-FF",
                "hostname":"router.local","interface_index":3}]
        }
        assert client.post("/soc/windows/snapshot",json=data,headers=H).status_code == 201
        result = client.post("/soc/intelligence/devices/label",json={
            "mac":"AA-BB-CC-DD-EE-FF","alias":"My Router","trusted":True},headers=H)
        assert result.status_code == 200, result.text
        devices = client.get("/soc/intelligence/devices",headers=H).json()["devices"]
        assert devices[0]["alias"] == "My Router"
        assert devices[0]["trusted"] == 1
        assert client.get("/soc/intelligence/analytics",headers=H).json()["protocols"]["tcp"] == 1
        data["collected_at"] = time.time()
        data["neighbors"][0]["address"] = "192.168.1.20"
        data["connections"][0]["remote_address"] = "8.8.8.8"
        assert client.post("/soc/windows/snapshot",json=data,headers=H).status_code == 201
        alerts = client.get("/soc/intelligence/alerts",headers=H).json()["alerts"]
        assert len(alerts) >= 1
        alert_id = alerts[0]["id"]
        assert client.post("/soc/intelligence/alerts/triage",json={
            "observation_id":alert_id,"status":"acknowledged","note":"reviewed"},headers=H).status_code == 200
        assert any(a["id"] == alert_id for a in client.get(
            "/soc/intelligence/alerts?status=acknowledged",headers=H).json()["alerts"])
        assert client.get("/soc/intelligence/devices").status_code == 401


def test_analyst_without_snapshot(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setattr(soc, "DB", tmp_path / "empty.sqlite3")
    with TestClient(app) as client:
        result = client.post("/soc/intelligence/analyst",json={"question":"What changed?"},headers=H)
        assert result.status_code == 404
