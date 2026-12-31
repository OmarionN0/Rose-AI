"""Local-first AI gateway: planning only, no email/job/OS side effects."""
import hmac
import os
from typing import Literal
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field
from .permissions import TOOLS, Decision, evaluate
from .ollama_client import chat as ollama_chat, OllamaError
from . import approvals

app = FastAPI(title="R.O.S.E. AI 2.0 Core", version="0.1.0", docs_url=None, redoc_url=None)


def dev_auth_enabled() -> bool:
    return os.getenv("ROSE_DEV_NO_AUTH", "").lower() == "true"


def authorize(request: Request, authorization: str | None = Header(default=None)):
    # Explicit opt-in, loopback clients only. Never use with exposed/proxied API.
    if dev_auth_enabled() and request.client and request.client.host in ("127.0.0.1", "::1"):
        return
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
    return {"status": "ok", "mode": "local_only", "dev_no_auth": dev_auth_enabled()}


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


class ApprovalRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=100)
    payload: dict


class ApprovalDecision(BaseModel):
    digest: str = Field(min_length=64, max_length=64)
    approve: bool


@app.post("/approvals", status_code=201, dependencies=[Depends(authorize)])
def create_approval(request: ApprovalRequest):
    try:
        return approvals.create(request.tool, request.payload)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@app.get("/approvals", dependencies=[Depends(authorize)])
def list_approvals():
    return approvals.list_all()


@app.post("/approvals/{approval_id}/decision", dependencies=[Depends(authorize)])
def decide_approval(approval_id: str, request: ApprovalDecision):
    try:
        return approvals.decide(approval_id, request.digest, request.approve)
    except KeyError:
        raise HTTPException(404, "Approval not found")
    except ValueError as exc:
        raise HTTPException(409, str(exc))


# SOC routes are read-only and use the same bearer-token authorization.
from .soc import router as soc_router
app.include_router(soc_router)

# Additional authenticated, local-only SOC intelligence endpoints.
from .soc_intelligence import router as intelligence_router
app.include_router(intelligence_router)

# Scoped Kali WSL2 diagnostics (explicit target allowlist required).
from .kali_runner import router as kali_router
app.include_router(kali_router)

# Passive network discovery and historical ghost-device heuristics.
from .network_discovery import router as network_router
app.include_router(network_router)
from .ghost_detection import router as ghost_router
app.include_router(ghost_router)

# Authenticated offline capture metadata analysis; no live sniffing.
from .packet_analysis import router as packets_router
app.include_router(packets_router)

# Manual device baselines and passive evidence-qualified SOC correlation.
from .soc_correlation import router as correlation_router
app.include_router(correlation_router)

# Passive threat detection, investigation workflows and local model streaming.
from .soc_operations import router as operations_router
app.include_router(operations_router)
from .analyst_stream import router as analyst_stream_router
app.include_router(analyst_stream_router)

# Fixed, read-only terminal command catalog; no arbitrary shell access.
from .terminal import router as terminal_router
app.include_router(terminal_router)

# Offline IP intelligence with explicit opt-in public geolocation.
from .ip_intelligence import router as ip_intelligence_router
app.include_router(ip_intelligence_router)

# Synthetic spoofing exercises; no packet transmission.
from .spoof_lab import router as spoof_lab_router
app.include_router(spoof_lab_router)
