"""Detection priority settings, alert suppression and local analyst grounding."""
import time
from fastapi.testclient import TestClient
from core import soc, soc_intelligence
from core.main import app

TOKEN = "phase-3-6-test-token-1234567890abcdef"
HEADERS = {"Authorization": "Bearer " + TOKEN}


def sample(remote="8.8.8.8"):
    return {
        "hostname":"MSI-TEST","collected_at":time.time(),"neighbors":[],
        "connections":[
            {"protocol":"tcp","local_address":"0.0.0.0","local_port":3389,
             "remote_address":"0.0.0.0","remote_port":0,"state":"Listen",
             "pid":10,"process_name":"service.exe"},
            {"protocol":"tcp","local_address":"192.168.1.2","local_port":53000,
             "remote_address":remote,"remote_port":443,"state":"Established",
             "pid":11,"process_name":"browser.exe"}
        ]
    }


def test_severity_thresholds_and_suppression(tmp_path,monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN",TOKEN)
    monkeypatch.setattr(soc,"DB",tmp_path/"soc.sqlite3")
    with TestClient(app) as c:
        for _ in range(3):
            assert c.post("/soc/windows/snapshot",json=sample(),headers=HEADERS).status_code == 201
        alerts = c.get("/soc/intelligence/alerts",headers=HEADERS).json()["alerts"]
        assert len([a for a in alerts if a["kind"]=="sensitive_listener"]) == 1
        medium = next(a for a in alerts if a["kind"]=="sensitive_listener")
        assert medium["severity"]=="medium" and medium["score"]==50
        assert "probability" in medium["rationale"]
        settings = c.post("/soc/intelligence/settings",json={"enabled":True,"minimum_severity":"high"},headers=HEADERS)
        assert settings.status_code==200
        assert c.get("/soc/intelligence/alerts",headers=HEADERS).json()["alerts"] == []
        assert c.post("/soc/intelligence/settings",json={"enabled":False,"minimum_severity":"info"},headers=HEADERS).status_code == 200
        assert c.get("/soc/intelligence/alerts",headers=HEADERS).json()["alerts"] == []
        assert c.post("/soc/intelligence/settings",json={"enabled":True,"minimum_severity":"info"},headers=HEADERS).status_code == 200
        assert len(c.get("/soc/intelligence/alerts",headers=HEADERS).json()["alerts"]) >= 1


def test_analyst_uses_local_summary_without_actions(tmp_path,monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN",TOKEN)
    monkeypatch.setattr(soc,"DB",tmp_path/"soc.sqlite3")
    captured=[]
    def fake_local_chat(prompt):
        captured.append(prompt)
        return {"answer":"Review expected RDP configuration.","model":"mock-local","executed":False}
    monkeypatch.setattr(soc_intelligence,"local_chat",fake_local_chat)
    with TestClient(app) as c:
        assert c.post("/soc/windows/snapshot",json=sample(),headers=HEADERS).status_code == 201
        response=c.post("/soc/intelligence/analyst",json={"question":"What needs review?"},headers=HEADERS)
        assert response.status_code == 200, response.text
        result=response.json()
        assert result["executed"] is False
        assert result["observations_used"] >= 1
        assert result["telemetry_stale"] is False
        assert "sensitive_listener" in captured[0]
        assert c.post("/soc/intelligence/analyst",json={"question":"x"}).status_code == 401
