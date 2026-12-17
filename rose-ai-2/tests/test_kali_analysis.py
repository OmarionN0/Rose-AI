"""Kali scan interpretation and comparison tests."""
import json
from unittest.mock import patch
from fastapi.testclient import TestClient
from core.main import app
from core.kali_runner import initialize
from core.soc import database


def test_analysis_and_comparison(monkeypatch, tmp_path):
    monkeypatch.setenv("ROSE_DEV_NO_AUTH", "true")
    monkeypatch.setenv("ROSE_SOC_DB", str(tmp_path / "kali-tests.sqlite3"))
    # Mock local Ollama so the test never requires a running model.
    with patch("core.kali_runner.execute") as execute, patch("core.ollama_client.chat") as chat:
        execute.return_value.returncode = 0
        execute.return_value.stdout = (
            '<nmaprun><host><ports><port protocol="tcp" portid="22">'
            '<state state="closed"/><service name="ssh"/></port></ports></host></nmaprun>'
        )
        chat.return_value = {"model": "test-model", "answer": "No open services observed."}
        with TestClient(app, client=("127.0.0.1", 12345)) as client:
            first = client.post("/soc/kali/scan", json={"target": "127.0.0.1"})
            assert first.status_code == 200
            scan_id = first.json()["id"]
            response = client.post("/soc/kali/analyze", json={"scan_id": scan_id})
            assert response.status_code == 200
            assert response.json()["executed"] is False
            assert "No open" in response.json()["analysis"]
            comparison = client.get(f"/soc/kali/compare/{scan_id}")
            assert comparison.status_code == 200
            assert comparison.json()["previous_scan_id"] is None
            assert client.post("/soc/kali/analyze", json={"scan_id": 999999}).status_code == 404
