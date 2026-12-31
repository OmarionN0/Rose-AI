"""Offline packet parser and authentication regression tests."""
import base64
import struct
import pytest
from fastapi.testclient import TestClient
from core.main import app
from core.packet_analysis import analyze, frames, MAX_BYTES


def sample_pcap(count=1):
    # Ethernet + IPv4 + TCP SYN, no payload or network access.
    ip = bytes.fromhex("450000280000000040060000c0a8380ac0a83814")
    tcp = struct.pack("!HHIIHHHH", 12345, 443, 0, 0, 0x5002, 1024, 0, 0)
    frame = bytes.fromhex("00112233445566778899aabb0800") + ip + tcp
    header = bytes.fromhex("d4c3b2a1") + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    return header + b"".join(struct.pack("<IIII", 1, i, len(frame), len(frame)) + frame for i in range(count))


def test_pcap_tcp_metadata_and_syn_observation():
    result = analyze(sample_pcap(101))
    assert result["packet_count"] == 101
    assert result["protocols"]["tcp"] == 101
    assert result["top_sources"][0][0] == "192.168.56.10"
    assert result["findings"][0]["kind"] == "syn_volume_observation"
    assert "not a verified attack" in result["findings"][0]["explanation"]


def test_rejects_bad_and_oversized_capture():
    with pytest.raises(ValueError):
        list(frames(b"invalid"))
    with pytest.raises(ValueError):
        list(frames(b"0" * (MAX_BYTES + 1)))


def test_out_of_scope_target_cannot_be_requested(monkeypatch):
    # No target parameter or active operations exist in this offline endpoint.
    monkeypatch.setenv("ROSE_DEV_NO_AUTH", "true")
    with TestClient(app, client=("127.0.0.1", 12345)) as client:
        response = client.post("/soc/packets/analyze", json={
            "filename": "sample.pcap", "content_base64": base64.b64encode(sample_pcap()).decode(),
            "target": "8.8.8.8"})
        assert response.status_code == 200
        assert response.json()["capture_active"] is False


def test_packet_endpoints_require_auth(monkeypatch):
    monkeypatch.delenv("ROSE_DEV_NO_AUTH", raising=False)
    monkeypatch.delenv("ROSE_AI_TOKEN", raising=False)
    with TestClient(app) as client:
        assert client.get("/soc/packets/history").status_code == 503
        assert client.post("/soc/packets/analyze", json={
            "filename": "sample.pcap", "content_base64": base64.b64encode(sample_pcap()).decode()
        }).status_code == 503


def test_truncated_record_rejected():
    with pytest.raises(ValueError, match="Truncated PCAP record"):
        analyze(sample_pcap() + b"extra")
