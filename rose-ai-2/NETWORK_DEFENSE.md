# R.O.S.E. Network Defense Suite — Phase 1

This is an **authenticated, read-only cybersecurity workbench** in the existing dashboard under **Cybersecurity SOC**.

## Implemented
- IP classification: offline IPv4/IPv6 public/private/reserved/loopback flags; no tracking or geolocation.
- Firewall Lab: compare a manually supplied expected allow/deny rule with an observed result; no firewall writes or network probes.
- VPN Diagnostics: compare manually measured before/after public IP and supplied DNS resolvers; explicitly not proof of leak protection.
- Traffic Inspector: summarize supplied JSON flow records by protocol, bytes and destination; no sniffing.
- Event Log: record and retrieve up to 200 manual security events in `~/.rose-ai-2/soc-events.sqlite3`.
- All `/soc/*` routes require the existing `ROSE_AI_TOKEN` bearer token.
- Responsive SOC UI in the React dashboard.

## Run
From `~/ROSE-AI-2`, pull `feature/rose-ai-2-core`. Start the backend as usual:
```bash
cd rose-ai-2
source .venv/bin/activate
export ROSE_AI_TOKEN='YOUR_EXISTING_32_PLUS_CHARACTER_SECRET'
uvicorn core.main:app --host 127.0.0.1 --port 8010
```
Start the Vite dashboard from `rose-ai-2/dashboard` with `npm run dev`. Navigate to **Cybersecurity SOC** and enter the same bearer token through connection settings.

## API example (authorized local testing)
```bash
curl -s -X POST http://127.0.0.1:8010/soc/ip \
  -H "Authorization: Bearer $ROSE_AI_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"address":"192.168.1.1"}'
```
The dashboard uses Vite's `/api` proxy; direct FastAPI routes are `/soc/...`.

## Not yet implemented
Live sensor ingestion, Suricata/Zeek/pfSense integration, PCAP parsing, active host discovery, reputation feeds, CVE scanning, VPN leak testing, firewall rule modification, and push notifications. These require explicit network scope, dependencies, privilege boundaries, and real-device validation. **Do not claim the suite actively monitors or blocks traffic yet.**

## Security
Keep SOC Lab isolated, bind the backend to loopback, use the token and private Tailscale access for remote use, never enable Tailscale Funnel or forward router ports, and require review/rollback before future blocking actions.
