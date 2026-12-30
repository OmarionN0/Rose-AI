"""IP intelligence safety tests; network access is always mocked."""
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from core.main import app
from core import ip_intelligence, soc

TOKEN = "ip-intelligence-test-token-123456789012345"
AUTH = {"Authorization": "Bearer " + TOKEN}


def test_offline_classification():
    assert ip_intelligence.classify("192.168.1.1")["public"] is False
    assert ip_intelligence.classify("8.8.8.8")["public"] is True
    with pytest.raises(HTTPException):
        ip_intelligence.classify("example.com")


def test_online_is_opt_in_and_never_sends_private_ips(monkeypatch):
    monkeypatch.setenv("ROSE_IP_ONLINE_ENABLED", "true")
    with pytest.raises(HTTPException) as error:
        ip_intelligence.lookup(ip_intelligence.Lookup(address="127.0.0.1", online=True))
    assert error.value.status_code == 422
    monkeypatch.setenv("ROSE_IP_ONLINE_ENABLED", "false")
    with pytest.raises(HTTPException) as error:
        ip_intelligence.lookup(ip_intelligence.Lookup(address="8.8.8.8", online=True))
    assert error.value.status_code == 403


def test_authenticated_endpoints_and_local_observations(tmp_path, monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.delenv("ROSE_DEV_NO_AUTH", raising=False)
    monkeypatch.setattr(soc, "DB", tmp_path / "soc.sqlite")
    with TestClient(app) as client:
        assert client.post("/soc/ip-intelligence/lookup", json={"address": "8.8.8.8"}).status_code == 401
        response = client.post("/soc/ip-intelligence/lookup", headers=AUTH,
                               json={"address": "8.8.8.8"})
        assert response.status_code == 200
        assert response.json()["location"] is None
        assert client.get("/soc/ip-intelligence/observed", headers=AUTH).json()["addresses"] == []
