# Phase 2 — Offline Packet Analysis

R.O.S.E. now supports authenticated, bounded **offline** PCAP and PCAPNG analysis through the SOC **Packet Analysis** tab.

## API

- `POST /soc/packets/analyze` with JSON `{"filename":"capture.pcap","content_base64":"..."}`.
- `GET /soc/packets/history?limit=20` returns normalized metadata and findings from SQLite.

Captures must be at most **4 MiB**, and at most **20,000 packets** are parsed. Supported: classic PCAP (microsecond/nanosecond timestamps), PCAPNG enhanced packet blocks (default microsecond resolution), Ethernet (including single 802.1Q tag), and raw IP. IPv4, IPv6 (without extension header parsing), TCP, UDP and ICMP metadata are summarized. DNS traffic is approximated by destination port 53, not DNS message parsing. No payloads or original capture files are stored.

This first increment flags elevated SYN-only packet counts; the finding is an **observation**, not a verified attack. It does not infer completed TCP handshakes, identify application-layer attacks, or guarantee full visibility from a partial capture.

## Run and test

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

Start the Vite dashboard in a second terminal:

```bash
cd ~/ROSE-AI-2/rose-ai-2/dashboard
npm run dev
```

## Security invariants

The endpoint has no target, interface, command, or capture-start parameter. It cannot scan, sniff, spoof, or send traffic. Existing authentication is reused. Captures are analyzed in memory; only bounded metadata summaries and filenames are persisted to the existing SQLite database. No dependencies were added. Use only captures you own or are authorized to analyze.

## Limitations and next steps

PCAPNG interface timestamp-resolution options and additional link types are not yet supported. Large files require a future bounded streaming upload design. Future work: richer protocol decoders, DNS query parsing, time-bucket analysis, false-positive tuning, and separately approved lab-only live capture.
