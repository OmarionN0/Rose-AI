"""Local-first AI gateway: planning only, no email/job/OS side effects."""
import hmac
import os
from typing import Literal
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from .permissions import TOOLS, Decision, evaluate
from .ollama_client import chat as ollama_chat, OllamaError

app = FastAPI(title="R.O.S.E. AI 2.0 Core", version="0.1.0", docs_url=None, redoc_url=None)


def authorize(authorization: str | None = Header(default=None)):
    token = os.getenv("ROSE_AI_TOKEN", "")
    if len(token) < 32:
        raise HTTPException(503, "Local authentication not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    if not hmac.compare_digest(authorization[7:], token):
        raise HTTPException(401, "Invalid token")


class ToolRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=100)
    intent: str = Field(min_length=1, max_length=1000)


class Plan(BaseModel):
    tool: str
    decision: Literal["allow", "approval_required", "deny"]
    executed: bool = False
    message: str


@app.get("/health")
def health():
    return {"status": "ok", "mode": "local_only"}


@app.get("/tools", dependencies=[Depends(authorize)])
def tools():
    return [{"name": item.name, "description": item.description, "permission": item.decision.value} for item in TOOLS.values()]


@app.post("/plan", response_model=Plan, dependencies=[Depends(authorize)])
def plan(request: ToolRequest):
    decision = evaluate(request.tool)
    messages = {
        Decision.ALLOW: "Permitted in principle; no connector or execution is implemented.",
        Decision.APPROVAL: "Requires explicit approval; no action was executed.",
        Decision.DENY: "Not permitted. Unknown tools and SOC access fail closed.",
    }
    return Plan(tool=request.tool, decision=decision.value, message=messages[decision])


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


@app.post("/chat", dependencies=[Depends(authorize)])
def chat(request: ChatRequest):
    try:
        return ollama_chat(request.message)
    except OllamaError:
        raise HTTPException(503, "Local model unavailable; check Ollama and model installation")
