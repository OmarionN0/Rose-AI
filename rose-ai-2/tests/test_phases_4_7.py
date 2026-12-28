"""Phase 4–7 passive threat and case regression tests."""
import base64
import json
import struct
from unittest.mock import patch
from fastapi.testclient import TestClient
from core.main import app
from core.threat_detection import inspect
from core.analyst_stream import stream_tokens


def pcap(packets):
    head = bytes.fromhex("d4c3b2a1") + struct.pack("<HHIIII",2,4,0,0,65535,1)
    return head + b"".join(struct.pack("<IIII",1,i,len(p),len(p))+p for i,p in enumerate(packets))


def arp_frame(mac,ip):
    eth = bytes.fromhex("ffffffffffff") + mac + bytes.fromhex("0806")
    arp = bytes.fromhex("0001080006040002") + mac + ip + bytes(6) + bytes(4)
    return eth+arp


def test_conflicting_arp_claims_not_verified_spoofing():
    ip = bytes([192,168,56,10])
    raw = pcap([arp_frame(bytes.fromhex("aabbccddee01"),ip),
                arp_frame(bytes.fromhex("aabbccddee02"),ip)])
    result = inspect(raw)
    assert result["active_operations"] is False
    assert result["findings"][0]["kind"] == "arp_conflicting_claims"
    assert "not verified" in result["findings"][0]["explanation"]


def test_no_capture_no_findings():
    result = inspect(pcap([]))
    assert result["packet_count"] == 0
    assert result["findings"] == []


def test_operations_endpoints_require_auth(monkeypatch):
    monkeypatch.delenv("ROSE_AI_TOKEN",raising=False)
    monkeypatch.delenv("ROSE_DEV_NO_AUTH",raising=False)
    with TestClient(app) as client:
        assert client.get("/soc/operations/overview").status_code == 503
        assert client.post("/soc/analyst/stream",json={"question":"test"}).status_code == 503
        assert client.post("/soc/operations/analyze",json={"filename":"test.pcap","content_base64":"AA=="}).status_code == 503


def test_offline_analysis_and_case_lifecycle(monkeypatch,tmp_path):
    from core import soc
    monkeypatch.setattr(soc,"DB",tmp_path/"test.sqlite3")
    monkeypatch.setenv("ROSE_DEV_NO_AUTH","true")
    with TestClient(app,client=("127.0.0.1",12345)) as client:
        result=client.post("/soc/operations/analyze",json={
            "filename":"authorized.pcap","content_base64":base64.b64encode(pcap([])).decode()})
        assert result.status_code==200,result.text
        assert result.json()["active_operations"] is False
        analysis_id=result.json()["analysis_id"]
        case=client.post("/soc/operations/cases",json={"title":"Review offline capture",
             "severity":"low","analysis_id":analysis_id})
        assert case.status_code==200,case.text
        case_id=case.json()["id"]
        assert client.post(f"/soc/operations/cases/{case_id}/update",
            json={"status":"investigating","note":"Reviewing benign explanations"}).status_code==200
        report=client.get(f"/soc/operations/cases/{case_id}/report")
        assert report.status_code==200
        assert report.json()["executed"] is False
        assert [event["type"] for event in report.json()["timeline"]] == ["created","status_changed"]
        assert report.json()["timeline"][1]["note"] == "Reviewing benign explanations"
        assert client.post(f"/soc/operations/cases/{case_id}/update",
            json={"status":"resolved","note":""}).status_code == 200
        final = client.get(f"/soc/operations/cases/{case_id}/report").json()
        assert final["notes"] == "Reviewing benign explanations"
        assert len(final["timeline"]) == 3
        linked=client.post(f"/soc/operations/cases/{case_id}/link-analysis",
            json={"analysis_id":analysis_id})
        assert linked.status_code==200,linked.text
        linked_report=client.get(f"/soc/operations/cases/{case_id}/report").json()
        assert linked_report["analysis_id"]==analysis_id
        assert linked_report["timeline"][-1]["type"]=="analysis_linked"
        assert client.post(f"/soc/operations/cases/{case_id}/link-analysis",
            json={"analysis_id":99999999}).status_code==404
        assert "No verified attack" in report.json()["conclusion"]
        assert client.post("/soc/operations/scan",json={"target":"8.8.8.8"}).status_code==404


def test_stream_is_local_and_never_executes():
    class FakeResponse:
        def __enter__(self): return self
        def __exit__(self,*args): return False
        def __iter__(self):
            return iter([b'{"message":{"content":"Safe observation"},"done":false}\n',
                         b'{"message":{"content":""},"done":true}\n'])
    with patch("core.analyst_stream.urllib.request.urlopen",return_value=FakeResponse()):
        tokens=list(stream_tokens("Explain defensive analysis"))
    assert json.loads(tokens[0])["executed"] is False
    assert json.loads(tokens[-1])["done"] is True


def test_grounded_analyst_uses_stored_capture(monkeypatch,tmp_path):
    from core import soc
    from core import analyst_stream
    monkeypatch.setattr(soc,"DB",tmp_path/"grounded.sqlite3")
    monkeypatch.setenv("ROSE_DEV_NO_AUTH","true")
    with TestClient(app,client=("127.0.0.1",12345)) as client:
        saved=client.post("/soc/operations/analyze",json={
            "filename":"sample.pcap","content_base64":base64.b64encode(pcap([])).decode()})
        assert saved.status_code==200
        aid=saved.json()["analysis_id"]
        observed=[]
        def fake_stream(question):
            observed.append(question)
            yield json.dumps({"token":"No configured thresholds met","executed":False})+"\n"
            yield json.dumps({"done":True,"executed":False})+"\n"
        monkeypatch.setattr(analyst_stream,"stream_tokens",fake_stream)
        response=client.post("/soc/analyst/stream",json={"question":"Analyze uploaded file","analysis_id":aid})
        assert response.status_code==200
        assert "sample.pcap" in observed[0]
        assert "packet_count" in observed[0]
        assert "No configured thresholds met" in response.text
        assert client.post("/soc/analyst/stream",json={"question":"Review","analysis_id":9999999}).status_code==404


def test_reasoning_not_returned_by_local_model():
    from core.ollama_client import public_answer
    assert public_answer("<think>secret internal reasoning</think>\nFinal answer")=="Final answer"
    assert public_answer("<think>unfinished private reasoning")==""


def test_stream_hides_split_think_tokens():
    class FakeResponse:
        def __enter__(self): return self
        def __exit__(self,*args): return False
        def __iter__(self):
            return iter([json.dumps({"message":{"content":part},"done":False}).encode()+b"\n"
                         for part in ["<thi","nk>private chain"," of thought</think>","Public summary"]]
                        +[b'{"message":{"content":""},"done":true}\n'])
    with patch("core.analyst_stream.urllib.request.urlopen",return_value=FakeResponse()):
        items=[json.loads(line) for line in stream_tokens("Explain")]
    answer="".join(x.get("token","") for x in items)
    assert answer=="Public summary"
    assert "private" not in answer
    assert items[-1]["done"] is True
