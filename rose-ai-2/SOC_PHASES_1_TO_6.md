# R.O.S.E. AI 2.0 — Six-phase SOC implementation

The implementation is **local-first and read-only**. Never expose the backend or Ollama to the public Internet. Treat unknown devices and first-seen destinations as review observations, not verified threats.

## Phase 1 — Reliability and regression tests
- SQLite transactions are committed on successful requests and rolled back on failure; connections close after use.
- Sensor distinguishes HTTP authorization, validation, and network failures.
- Run: `cd rose-ai-2 && python -m pytest -q && python -m compileall -q core`.
- Windows sensor requires manual verification on Windows PowerShell 5.1. Linux CI cannot validate PowerShell cmdlets.

## Phase 2 — Device intelligence
- Passive neighbor-cache inventory; DNS-cache hostname enrichment where available.
- `GET /soc/intelligence/devices` lists known neighbors and user-defined aliases.
- `POST /soc/intelligence/devices/label` accepts `{"mac":"AA-BB-CC-DD-EE-FF","alias":"Router","trusted":true}`.
- Trusted is a **user label**, not a cryptographic or malware-safety verdict.
- DHCP and router integration, vendor lookup and durable identity across MAC randomization are **not implemented**.

## Phase 3 — Detection and alert triage
- First-seen IP/MAC and process/destination pairs are recorded after the initial baseline.
- `GET /soc/intelligence/alerts` supports `status=all|open|acknowledged|dismissed`.
- `POST /soc/intelligence/alerts/triage` accepts `{"observation_id":1,"status":"acknowledged","note":"Reviewed"}`.
- Risk scoring, adaptive behavioral models, notification delivery and suppression windows are **not implemented**. A new remote IP alone is weak evidence.

## Phase 4 — Analytics
- `GET /soc/intelligence/analytics` returns snapshot-count timeline, protocol breakdown, top processes and destination counts.
- Dashboard displays summaries. These are **not** bandwidth measurements.

## Phase 5 — Local AI analyst
- `POST /soc/intelligence/analyst` accepts `{"question":"What looks unusual?"}`.
- The request sends a bounded summary of local telemetry to the configured **local** Ollama model. It does not send the full snapshot or execute tools.
- Model output can be mistaken; independently verify any finding.

## Phase 6 — Release readiness and operations
- Existing GitHub Actions workflows run Python tests and dashboard build on branch changes.
- API access requires `Authorization: Bearer <ROSE_AI_TOKEN>` with a 32+ character configured token.
- Start FastAPI on `127.0.0.1:8010`, dashboard on `127.0.0.1:5174`, and Windows sensor explicitly from Windows PowerShell.
- Rotate tokens if exposed. Do not commit tokens or captured network snapshots.
- SQLite data is stored under `~/.rose-ai-2/soc-events.sqlite3`; back it up with the application stopped.
- The latest 120 snapshots and 500 first-seen observations are retained. Device and baseline tables currently grow without an automatic retention limit.
- CI does not replace a live Windows/WSL integration test, performance benchmark, threat-detection validation, or security review.

## Local smoke test
1. `git pull --ff-only` on `feature/rose-ai-2-core`.
2. `cd rose-ai-2 && source .venv/bin/activate && python -m pytest -q`.
3. `cd dashboard && npm run build`.
4. Restart backend and dashboard, keeping both bound to loopback.
5. In Windows PowerShell, run `& $script -Once` with the same token as the backend.
6. Refresh Windows Live and verify device labels, alert triage, analytics, and AI response.
7. Check backend logs for unexpected 401, 422 or 500 responses.

**Completion criteria:** green CI on the latest commit, successful Windows PowerShell 5.1 sensor upload, valid UI rendering, repeated-snapshot baseline correctness, and no unexpected database growth or crashes during a sustained local run. These operational criteria must be checked on the target laptop.
