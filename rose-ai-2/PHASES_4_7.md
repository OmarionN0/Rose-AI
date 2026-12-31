# R.O.S.E. AI 2.0 — Phases 4–7

Implemented on \`feature/rose-ai-2-core\`. All SOC endpoints use existing bearer-token authentication; \`ROSE_DEV_NO_AUTH=true\` remains loopback-client-only. No new dependencies, allowlist changes or active network permissions.

## Phase 4 — Passive spoofing indicators

\`core/threat_detection.py\` analyzes bounded offline PCAP/PCAPNG frames for conflicting IPv4 ARP claims and multiple DNS responder IPs. These are **heuristic observations**, not proof of ARP/DNS/MAC spoofing. MAC spoofing cannot be confirmed from packet metadata alone. DNS contents and signatures are not verified.

## Phase 5 — Traffic anomaly indicators

The same offline detector summarizes SYN-only packet volume, contact with multiple destination/port pairs, UDP destination-port-53 request volume, and one-second packet-rate spikes. Thresholds are intentionally conservative and require analyst review. **No active load test or DDoS generator is included**: implementing lab-only active traffic requires a separate approval and isolated-network enforcement. Synthetic offline PCAP fixtures provide safe regression testing.

## Phase 6 — Local AI security analyst

\`POST /soc/operations/ai/review\` accepts \`{"case_id":1}\` and returns an evidence-grounded, non-executing local Ollama case review. \`POST /soc/analyst/stream\` accepts \`{"question":"..."}\` and streams newline-delimited JSON token events from the loopback-only Ollama endpoint. Neither route can execute tools, commands or network actions. Treat model output as an unverified interpretation.

## Phase 7 — SOC cases, timeline and reports

\`POST /soc/operations/analyze\` accepts \`{"filename":"authorized.pcap","content_base64":"..."}\`, max 4 MiB, and persists **metadata only**. \`GET /soc/operations/overview\` returns the latest 30 analyses and 100 cases. \`POST /soc/operations/cases\` creates a manually initiated investigation with title, severity, optional analysis ID and note. \`POST /soc/operations/cases/{case_id}/update\` updates status and note. \`GET /soc/operations/cases/{case_id}/report\` exports structured JSON evidence and conclusions. The React SOC tabs **Threat Operations** and **AI Analyst** expose these workflows.

No automatic blocking, spoofing, packet interception, traffic generation, credential collection, unauthorized scans, or model-driven execution is introduced.

## Run and verify

\`\`\`bash
cd ~/ROSE-AI-2
git switch feature/rose-ai-2-core
git pull --ff-only
cd rose-ai-2
source .venv/bin/activate
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q
export ROSE_DEV_NO_AUTH=true
python -m uvicorn core.main:app --host 127.0.0.1 --port 8010
\`\`\`

In a second terminal:

\`\`\`bash
cd ~/ROSE-AI-2/rose-ai-2/dashboard
npm run dev
\`\`\`

Import an authorized offline capture in **Cybersecurity SOC → Threat Operations**, review observations and create a case. Use **AI Analyst** for local streaming explanations. Reports are JSON rather than PDF.

## Known limitations

This is an initial, bounded implementation, not a production SIEM or comprehensive intrusion detection system. PCAPNG parsing is limited by the existing parser. DNS detection currently uses ports and responder addresses rather than full DNS answer validation. Live sensor collection, active lab-only load testing, richer timelines and analyst export formats remain future work. Attribution is not verified; packet timestamps and capture completeness affect interpretation.

## Incremental investigation UI follow-up

The Threat Operations tab now links cases to an explicitly selected capture analysis, allows severity selection, updates case status and notes, displays structured JSON reports and invokes local AI case review. Its analyst view consumes NDJSON incrementally, and its analysis list displays the first 30 one-second traffic buckets as a textual timeline. This is a preliminary timeline, not a chart or a full forensic event sequence.

Active isolated-lab load generation is intentionally not exposed: the approved passive implementation does not have a proven isolated-network enforcement mechanism or a bounded traffic-generation harness. This remains incomplete until a separately reviewed lab-only design and tests exist.

## Capture-to-analyst integration

Importing an offline capture in Threat Operations automatically selects its saved analysis. The authenticated streaming endpoint accepts an optional analysis ID, retrieves bounded stored metadata and supplies that context to the local model. No raw capture bytes, commands or credentials are passed to the model. Without a selected analysis, the analyst cannot infer an uploaded file.

Existing cases can be linked to a selected analysis with the Link selected analysis control. This refreshes stored findings and records an analysis_linked audit event. AI case reviews include linked capture metadata when available. Findings remain unverified observations.

Ollama requests use think=false and a /no_think instruction. Tagged reasoning blocks are filtered, including split streaming chunks. The endpoint returns a safe error if the local Ollama service is unavailable. Confirm ollama serve is running and ROSE_OLLAMA_MODEL is installed. Models may not always obey formatting instructions; review responses.

Tests cover stored capture context, invalid IDs, case linking and reasoning suppression.
