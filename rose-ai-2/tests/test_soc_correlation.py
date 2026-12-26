"""Phase 3 baseline and passive correlation tests."""
from fastapi.testclient import TestClient
from core.main import app
from core.soc_correlation import correlate, normalize_mac
import pytest


def test_baseline_ip_correlation_does_not_claim_attribution():
    baselines = [("AA:BB:CC:DD:EE:01","192.168.56.10","Lab",1.0,"")]
    observations = [("192.168.56.20","AA:BB:CC:DD:EE:01",2.0)]
    analyses = [(1,3.0,"owned.pcap",'{"top_sources":[["192.168.56.10",3]],"top_destinations":[]}')]
    result = correlate(baselines,observations,analyses)
    assert result["findings"][0]["kind"] == "baseline_address_difference"
    assert result["packet_links"][0]["identity_verified"] is False
    assert result["packet_links"][0]["baseline_candidates"][0]["mac"] == baselines[0][0]


def test_no_baseline_no_device_attribution():
    result = correlate([],[],[(1,1.0,"capture.pcap",'{"top_sources":[["8.8.8.8",10]]}')])
    assert result["packet_links"][0]["baseline_candidates"] == []
    assert result["packet_links"][0]["identity_verified"] is False


def test_mac_validation():
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"
    with pytest.raises(ValueError):
        normalize_mac("not-a-mac")


def test_correlation_requires_auth(monkeypatch):
    monkeypatch.delenv("ROSE_DEV_NO_AUTH",raising=False)
    monkeypatch.delenv("ROSE_AI_TOKEN",raising=False)
    with TestClient(app) as client:
        assert client.get("/soc/correlation/overview").status_code == 503
        assert client.post("/soc/correlation/baseline",json={"mac":"AA:BB:CC:DD:EE:01","address":"192.168.56.10"}).status_code == 503


def test_out_of_scope_target_cannot_be_scanned_via_correlation(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH","true")
    with TestClient(app,client=("127.0.0.1",12345)) as client:
        response = client.get("/soc/correlation/overview",params={"target":"8.8.8.8"})
        assert response.status_code == 200
        assert "note" in response.json()
        assert "No active network operations" in response.json()["note"]
        assert client.post("/soc/correlation/scan",json={"target":"8.8.8.8"}).status_code == 404


def test_invalid_baseline_rejected(monkeypatch):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH","true")
    with TestClient(app,client=("127.0.0.1",12345)) as client:
        assert client.post("/soc/correlation/baseline",json={"mac":"invalid","address":"8.8.8.8"}).status_code == 422
