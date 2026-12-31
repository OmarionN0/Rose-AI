"""Offline spoofing simulator tests; no packet transmission."""
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from core.main import app
from core import spoof_lab

TOKEN = "spoof-lab-test-token-12345678901234567890"
AUTH = {"Authorization": "Bearer " + TOKEN}


def test_conflicting_claims_are_observations_not_attacks():
    data = spoof_lab.simulate(spoof_lab.Simulation(claims=[
        spoof_lab.Claim(address="192.168.56.1", mac="aa:bb:cc:00:00:01", sequence=1),
        spoof_lab.Claim(address="192.168.56.1", mac="aa:bb:cc:00:00:02", sequence=2),
    ]))
    assert data["network_packets_sent"] == 0
    assert data["executed"] is False
    assert len(data["findings"]) == 1
    assert data["findings"][0]["kind"] == "arp_conflicting_claims"


def test_invalid_mac_and_public_address_rejected():
    for address, mac in [("8.8.8.8", "aa:bb:cc:00:00:01"),
                         ("192.168.1.1", "not-a-mac")]:
        with pytest.raises(HTTPException) as error:
            spoof_lab.simulate(spoof_lab.Simulation(claims=[
                spoof_lab.Claim(address=address, mac=mac, sequence=0)]))
        assert error.value.status_code == 422


def test_auth_required(monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.delenv("ROSE_DEV_NO_AUTH", raising=False)
    payload = {"claims": [{"address": "192.168.1.1", "mac": "aa:bb:cc:00:00:01", "sequence": 0}]}
    with TestClient(app) as client:
        assert client.post("/soc/spoof-lab/simulate", json=payload).status_code == 401
        response = client.post("/soc/spoof-lab/simulate", headers=AUTH, json=payload)
        assert response.status_code == 200
        assert response.json()["findings"] == []
