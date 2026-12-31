"""Additional offline SOC regression coverage."""
import base64
import json
import struct
from fastapi.testclient import TestClient
from core.main import app
from core.threat_detection import inspect


def pcap(frames):
    header = bytes.fromhex("d4c3b2a1") + struct.pack("<HHIIII",2,4,0,0,65535,1)
    return header + b"".join(struct.pack("<IIII",1,i,len(frame),len(frame))+frame for i,frame in enumerate(frames))


def test_syn_volume_is_observation_only():
    eth = bytes.fromhex("00112233445566778899aabb0800")
    ip = bytes.fromhex("450000280000000040060000c0a8380ac0a83814")
    tcp = struct.pack("!HHIIHHHH",12345,443,0,0,0x5002,1024,0,0)
    result = inspect(pcap([eth+ip+tcp]*101))
    assert any(x["kind"]=="syn_volume" for x in result["findings"])
    assert result["active_operations"] is False
    assert all("verified" in x["explanation"] or "scanning" in x["explanation"] for x in result["findings"])


def test_capture_validation(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH","true")
    with TestClient(app,client=("127.0.0.1",12345)) as client:
        assert client.post("/soc/operations/analyze",json={"filename":"capture.txt","content_base64":"AA=="}).status_code==422
        assert client.post("/soc/operations/analyze",json={"filename":"capture.pcap","content_base64":"not base64"}).status_code==422


def test_report_and_review_missing_case(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH","true")
    with TestClient(app,client=("127.0.0.1",12345)) as client:
        assert client.get("/soc/operations/cases/99999999/report").status_code==404
        assert client.post("/soc/operations/ai/review",json={"case_id":99999999}).status_code==404
