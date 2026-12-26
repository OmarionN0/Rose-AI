# Phase 3 — Device Baselines and SOC Correlation

Phase 3 adds **explicit manual device baselines**, investigation notes, and passive evidence-qualified correlation between Windows neighbor observations and stored offline packet-analysis summaries.

## API

- `GET /soc/correlation/overview`: returns baselines, historical address differences, offline capture IP matches and investigation history.
- `POST /soc/correlation/baseline`: JSON `{"mac":"AA:BB:CC:DD:EE:01","address":"192.168.56.10","alias":"Lab VM","note":""}`.
- `POST /soc/correlation/investigation`: JSON `{"mac":"AA:BB:CC:DD:EE:01","status":"investigating","note":"Checking DHCP lease"}`.

All endpoints use existing authorization. Baselines are created or updated **only on explicit user submission**, never automatically. The UI confirms a baseline write before sending. Investigation updates are explicitly initiated in the dashboard. Data is stored in existing SQLite at `~/.rose-ai-2/soc-events.sqlite3`.

## Security and evidentiary limitations

A baseline records a user assertion, **not a verified device identity**. An IP appearing in an offline capture and a manually entered IP baseline is **not proof** that the named device sent the traffic. Windows neighbor history can reflect DHCP, NAT, randomized MAC addresses or network reassignment. Correlation findings are observations, not verified compromise. No network scanning, packet interception, target expansion, blocking or external calls are added.

## Run

```bash
cd ~/ROSE-AI-2
git switch feature/rose-ai-2-core
git pull --ff-only
cd rose-ai-2
source .venv/bin/activate
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q
export ROSE_DEV_NO_AUTH=true
python -m uvicorn core.main:app --host 127.0.0.1 --port 8010
```

In another terminal:

```bash
cd ~/ROSE-AI-2/rose-ai-2/dashboard
npm run dev
```

Open Cybersecurity SOC → **SOC Correlation**. Add a manual baseline, load existing Windows observations and PCAP analyses, then refresh correlation. No new dependency or environment variable is required.

## Next

Improve MAC normalization across existing Windows observations, support explicit evidence timestamps, and add investigation filters, protocol-aware correlation and dashboard timelines.
