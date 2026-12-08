# R.O.S.E. AI 2.0 — isolated hybrid-ready core

**Status:** Phase 1 scaffold. The gateway currently provides authenticated tool discovery and a fail-closed permission **planning** API. It does **not** send email, search jobs, submit applications, execute commands, run an LLM, or access SOC Lab. Do not mistake a plan for execution.

## Architecture

- **Local trusted core:** FastAPI bound to `127.0.0.1`; credentials remain on the user's device.
- **Agent modules:** email, jobs, research, productivity and computer agents will be added behind typed tool adapters.
- **SOC Lab:** separate repository/module boundary; disabled by default. Future integration must be read-only, redacted and separately authorized.
- **Hybrid access:** future authenticated remote gateway with narrowly scoped requests and no public exposure of local API, Ollama, or SOC telemetry. Remote access is **not yet implemented**.
- **Approvals:** sending email, submitting applications and writing files must require explicit approval tied to the exact action/payload. No approval execution engine exists yet.
- **LLM:** Ollama will be added as an optional local reasoning provider; its output must never grant permissions or invoke unregistered tools.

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

## Next milestones

1. Persistent, expiring approvals with payload hashes and one-time consumption; audit logging.
2. Local Ollama client with strict timeouts, no automatic tool execution, and prompt-injection defenses.
3. OAuth connector adapters, secret vault and least-privilege scopes for email and jobs.
4. React control center with approval inbox and activity log.
5. Secure remote access design and implementation, with device authentication and revocation.
6. Optional read-only SOC Lab summary bridge with redaction and independent consent.

**Safety:** Never bind the core to a public interface, commit tokens, or route raw SOC logs to a remote service.
