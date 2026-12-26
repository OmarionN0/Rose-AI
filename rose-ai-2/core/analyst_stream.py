"""Local-only Ollama token streaming; model output cannot invoke tools."""
import json
import os
import urllib.error
import urllib.request
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from .main import authorize
from .ollama_client import local_endpoint, SYSTEM_PROMPT, OllamaError

router = APIRouter(prefix="/soc/analyst",tags=["Local AI streaming"],dependencies=[Depends(authorize)])


class Prompt(BaseModel):
    question: str = Field(min_length=1,max_length=4000)


def stream_tokens(question):
    model = os.getenv("ROSE_OLLAMA_MODEL","qwen3:4b")
    if not model or len(model) > 100 or any(c.isspace() for c in model):
        yield json.dumps({"error":"Invalid local model"})+"\n"
        return
    payload = json.dumps({"model":model,"stream":True,"think":False,
        "messages":[{"role":"system","content":SYSTEM_PROMPT+" Explain defensive cybersecurity concepts only; never claim tool execution."},
                    {"role":"user","content":question}],
        "options":{"temperature":0.3,"num_predict":512}}).encode()
    req = urllib.request.Request(local_endpoint()+"/api/chat",data=payload,method="POST",
                                 headers={"Content-Type":"application/json"})
    total = 0
    try:
        with urllib.request.urlopen(req,timeout=45) as response:
            for line in response:
                if len(line)>65536:
                    yield json.dumps({"error":"Model chunk too large"})+"\n"
                    return
                obj = json.loads(line)
                chunk = obj.get("message",{}).get("content","")
                if not isinstance(chunk,str):
                    continue
                total += len(chunk)
                if total>100000:
                    yield json.dumps({"error":"Model output limit reached"})+"\n"
                    return
                if chunk:
                    yield json.dumps({"token":chunk,"executed":False})+"\n"
                if obj.get("done"):
                    break
    except (urllib.error.URLError,TimeoutError,OSError,ValueError,KeyError) as exc:
        yield json.dumps({"error":"Local Ollama streaming unavailable"})+"\n"
        return
    yield json.dumps({"done":True,"executed":False})+"\n"


@router.post("/stream")
def analyst_stream(payload:Prompt):
    # Newline-delimited JSON to support bounded incremental rendering.
    return StreamingResponse(stream_tokens(payload.question),media_type="application/x-ndjson",
                             headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})
