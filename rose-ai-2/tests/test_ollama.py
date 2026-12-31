import io
import json
import pytest
from fastapi.testclient import TestClient
from core import ollama_client
from core.main import app

TOKEN = "synthetic-test-only-" + "a" * 40
HEADERS = {"Authorization": "Bearer " + TOKEN}

class FakeResponse:
    status = 200
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def read(self, size):
        return json.dumps({"message": {"content": "Synthetic local response"}}).encode()


def test_chat_uses_local_only_and_never_executes(monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    monkeypatch.setenv("ROSE_OLLAMA_MODEL", "qwen3:8b")
    def fake_open(request, timeout):
        assert request.full_url == "http://127.0.0.1:11434/api/chat"
        assert timeout == 45
        payload = json.loads(request.data)
        assert "tools" not in payload
        assert payload["think"] is False
        assert payload["messages"][0]["role"] == "system"
        return FakeResponse()
    monkeypatch.setattr(ollama_client.urllib.request, "urlopen", fake_open)
    response = TestClient(app).post("/chat", headers=HEADERS, json={"message": "Explain the project"})
    assert response.status_code == 200
    assert response.json() == {"model": "qwen3:8b", "answer": "Synthetic local response", "executed": False}


def test_no_unauthorized_chat(monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    assert TestClient(app).post("/chat", json={"message": "hello"}).status_code == 401


@pytest.mark.parametrize("url", ["http://example.com:11434", "https://127.0.0.1:11434", "http://192.168.1.10:11434", "http://localhost:11434", "http://127.0.0.1:11434/path"])
def test_non_loopback_or_unexpected_url_rejected(monkeypatch, url):
    monkeypatch.setenv("ROSE_OLLAMA_URL", url)
    with pytest.raises(ollama_client.OllamaError):
        ollama_client.local_endpoint()


def test_ollama_failure_is_sanitized(monkeypatch):
    monkeypatch.setenv("ROSE_AI_TOKEN", TOKEN)
    def fail(*args, **kwargs):
        raise ollama_client.urllib.error.URLError("secret internal detail")
    monkeypatch.setattr(ollama_client.urllib.request, "urlopen", fail)
    response = TestClient(app).post("/chat", headers=HEADERS, json={"message": "hi"})
    assert response.status_code == 503
    assert "secret internal detail" not in response.text
