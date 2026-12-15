"""Phase 3 rule regression: detection, cooldown and review triage."""
import time
from fastapi.testclient import TestClient
from core import soc
from core.main import app

TOKEN = "phase3-test-token-1234567890abcdefghijkl"
H = {"Authorization": f"Bearer {TOKEN}"}


def test_sensitive_service_deduplicated(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setattr(soc, "DB", tmp_path / "phase3.sqlite3")
    payload = {
        "hostname": "WINDOWS-TEST", "collected_at": time.time(),
        "neighbors": [], "connections": [
            {"protocol": "tcp", "local_address": "0.0.0.0", "local_port": 3389,
             "remote_address": "0.0.0.0", "remote_port": 0, "state": "Listen",
             "pid": 123, "process_name": "termservice.exe"},
            {"protocol": "tcp", "local_address": "192.168.1.5", "local_port": 50200,
             "remote_address": "8.8.8.8", "remote_port": 23, "state": "Established",
             "pid": 99, "process_name": "legacy.exe"}
        ]
    }
    with TestClient(app) as client:
        for _ in range(3):
            payload["collected_at"] = time.time()
            result = client.post("/soc/windows/snapshot", json=payload, headers=H)
            assert result.status_code == 201, result.text
        alerts = client.get("/soc/intelligence/alerts", headers=H).json()["alerts"]
        assert sum(a["kind"] == "sensitive_listener" for a in alerts) == 1
        assert sum(a["kind"] == "outbound_telnet" for a in alerts) == 1
        alert_id = next(a["id"] for a in alerts if a["kind"] == "sensitive_listener")
        result = client.post("/soc/intelligence/alerts/triage", json={
            "observation_id": alert_id, "status": "acknowledged", "note": "Expected RDP service"
        }, headers=H)
        assert result.status_code == 200
        reviewed = client.get("/soc/intelligence/alerts?status=acknowledged", headers=H).json()["alerts"]
        assert any(a["id"] == alert_id for a in reviewed)
