# R.O.S.E. AI 2.0 — isolated hybrid-ready core

**Status:** Phase 1 local AI chat dashboard and non-executing approval queue. The gateway currently provides authenticated tool discovery and a fail-closed permission **planning** API. It does **not** send email, search jobs, submit applications, execute commands, or access SOC Lab. It now supports **local Ollama chat** with no tool execution. Do not mistake a plan for execution.

## Architecture

- **Local trusted core:** FastAPI bound to `127.0.0.1`; credentials remain on the user's device.
- **Agent modules:** email, jobs, research, productivity and computer agents will be added behind typed tool adapters.
- **SOC Lab:** separate repository/module boundary; disabled by default. Future integration must be read-only, redacted and separately authorized.
- **Hybrid access:** future authenticated remote gateway with narrowly scoped requests and no public exposure of local API, Ollama, or SOC telemetry. Remote access is **not yet implemented**.
- **Approvals:** sending email, submitting applications and writing files must require explicit approval tied to the exact action/payload. An expiring SQLite approval queue with payload digests and audit entries exists, but approving an action **never executes** it.
- **LLM:** Local Ollama chat is implemented with strict loopback URL validation, request timeout, output cap, and no tool calls. Its output never grants permissions.

## Run locally (development only)

```bash
cd rose-ai-2
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export ROSE_AI_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn core.main:app --host 127.0.0.1 --port 8010
```

The token is only held in the current shell session. Do not paste it into GitHub or chat. Windows PowerShell uses a different environment variable syntax. `GET /health` is unauthenticated; `GET /tools` and `POST /plan` require a bearer token. Tests: `python -m pytest -q`.

## Ollama setup and model selection

The default is **qwen3:4b** with `think: false`, selected after observing substantially better GPU offloading on the MSI RTX 3050 (4 GB VRAM). Use **qwen3:8b** only when slower, more demanding reasoning is acceptable. Larger models may be slower or fail to load; actual performance depends on RAM/VRAM and context settings. No external hosted model is called.

```bash
ollama pull qwen3:4b
export ROSE_OLLAMA_MODEL=qwen3:4b
# Ollama should be available only at http://127.0.0.1:11434
```

After starting the API, `POST /chat` with a bearer token and JSON `{"message":"Hello"}` returns a model answer and `executed:false`. There is no automatic tool execution, email access, or SOC access. Never expose Ollama or this API publicly. The local model may still produce inaccurate answers.

## Next milestones

1. Persistent, expiring approvals with payload hashes and one-time consumption; audit logging.
2. Harden the local Ollama client with response-size checks, input redaction, and adversarial prompt-injection tests; benchmark 4b vs 8b on the actual laptop.
3. OAuth connector adapters, secret vault and least-privilege scopes for email and jobs.
4. React control center with approval inbox and activity log.
5. Secure remote access design and implementation, with device authentication and revocation.
6. Optional read-only SOC Lab summary bridge with redaction and independent consent.

**Safety:** Never bind the core to a public interface, commit tokens, or route raw SOC logs to a remote service.

## React control center

Open a **second WSL terminal** after the API is running:

```bash
cd ~/ROSE-AI-2/rose-ai-2/dashboard
npm install
npm run dev
```

Visit **http://127.0.0.1:5174** in the Windows browser. Paste the **same** `ROSE_AI_TOKEN` that the API was started with; the UI keeps it only in tab memory, not localStorage. The dashboard supports local chat and viewing/approving/rejecting pending requests. Approval decisions are recorded but **do not send emails or submit applications**. Chat history is currently held in the browser tab, not persistent storage. The dashboard runs on loopback only.

## Approval API

Authenticated `POST /approvals` accepts `{"tool":"email.send","payload":{"to":"example@example.invalid","subject":"Draft"}}` for registered approval-required tools only. `GET /approvals` lists recent requests. `POST /approvals/{id}/decision` accepts `{"digest":"<exact SHA-256 digest from the request>","approve":true}`. Each request expires after 15 minutes and can be decided once; audit entries record creation and decision. **No execution connector is attached.** Approval records may contain sensitive proposed content and remain local in `approvals.sqlite3` (Git-ignored). Avoid storing credentials in payloads.

## Security limitations

The current bearer token is an initial local development mechanism, not a production session system. The Vite dev server and API must remain bound to loopback. Approval endpoints do not yet have a CSRF/session architecture suitable for remote access. Do not expose this app to the internet or a LAN. Before adding Gmail or job submissions, implement OAuth credential storage, action-specific validation, one-time approval consumption and verified execution logs.
