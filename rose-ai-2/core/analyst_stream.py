"""Local-only Ollama token streaming; model output cannot invoke tools."""
import json
import os
import urllib.error
import urllib.request
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from .main import authorize
from .ollama_client import local_endpoint, SYSTEM_PROMPT, OllamaError, public_answer

router = APIRouter(prefix="/soc/analyst",tags=["Local AI streaming"],dependencies=[Depends(authorize)])


class Prompt(BaseModel):
    question: str = Field(min_length=1,max_length=4000)
    analysis_id: int | None = Field(default=None,ge=1)


def stream_tokens(question):
    model = os.getenv("ROSE_OLLAMA_MODEL","qwen3:4b")
    if not model or len(model) > 100 or any(c.isspace() for c in model):
        yield json.dumps({"error":"Invalid local model"})+"\n"
        return
    payload = json.dumps({"model":model,"stream":True,"think":False,
        "messages":[{"role":"system","content":SYSTEM_PROMPT+" Explain defensive cybersecurity concepts only; never claim tool execution."},
                    {"role":"user","content":"/no_think\n"+question}],
        "options":{"temperature":0.3,"num_predict":512}}).encode()
    total = 0
    pending = ''
    try:
        req = urllib.request.Request(local_endpoint()+"/api/chat",data=payload,method="POST",
                                     headers={"Content-Type":"application/json"})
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
                    pending += chunk
                    prefix = pending.lstrip().lower()
                    if "<think>".startswith(prefix) or (prefix.startswith("<think>") and "</think>" not in prefix):
                        continue
                    cleaned = public_answer(pending,strip=False)
                    if cleaned:
                        yield json.dumps({"token":cleaned,"executed":False})+"\n"
                    pending = ""
                if obj.get("done"):
                    break
    except (urllib.error.URLError,TimeoutError,OSError,ValueError,KeyError,OllamaError) as exc:
        yield json.dumps({"error":"Local Ollama streaming unavailable. Check ollama serve and the installed model."})+"\n"
        return
    yield json.dumps({"done":True,"executed":False})+"\n"


@router.post("/stream")
def analyst_stream(payload:Prompt):
    # Newline-delimited JSON to support bounded incremental rendering.
    question = payload.question
    if payload.analysis_id is not None:
        from .soc_operations import grounded_prompt
        question = grounded_prompt(payload.question,payload.analysis_id)
    return StreamingResponse(stream_tokens(question),media_type="application/x-ndjson",
                             headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})
