# R.O.S.E. SOC — Suricata live alert ingestion (opt-in)

This integration ingests **real Suricata EVE JSON alert events** into R.O.S.E.'s authenticated SQLite SOC event log. It does not sniff packets itself, inspect packet payloads, configure firewalls, scan targets, or block IP addresses.

## Prerequisites
1. Suricata is installed and configured on a device/network you own or have permission to monitor.
2. Its EVE JSON output includes alert events (often `/var/log/suricata/eve.json`). Configure the monitored interface and rules separately according to Suricata documentation.
3. The bridge process can **read** the EVE file without root privileges. Prefer a restricted exported copy or dedicated log-read group. Do not loosen permissions broadly.
4. R.O.S.E. FastAPI is running locally at `127.0.0.1:8010` with a persistent `ROSE_AI_TOKEN` of at least 32 characters.

## Import existing alerts
```bash
cd ~/ROSE-AI-2/rose-ai-2
export ROSE_AI_TOKEN='YOUR_EXISTING_SECRET'
python sensors/suricata_bridge.py --file /path/to/authorized/eve.json --once
```

## Follow new alerts
```bash
python sensors/suricata_bridge.py --file /path/to/authorized/eve.json --follow
```
This follows appended lines in the chosen file. It does **not** yet handle log rotation, checkpointing, delivery retries, deduplication, or remote sensor transport. For reliable unattended production use those must be added. Stop with Ctrl+C.

## View alerts
Open the R.O.S.E. dashboard → **Cybersecurity SOC** → **Event Log** → **Refresh**. Suricata alerts are identified by category `suricata`. API status: `GET /soc/sensor/status` (authenticated). A recent alert is not proof the sensor is still connected.

## WSL caveats
WSL2 cannot necessarily observe your Windows host's full traffic or the entire LAN. To monitor pfSense/VLAN/DMZ traffic, deploy Suricata on an authorized sensor with appropriate SPAN/TAP or firewall logging, then use a secure log transfer into a local read-only file accessible to the bridge. Never expose the ingestion API publicly.

## Security and scope
Only monitor networks/devices you administer or have explicit authorization for. Keep R.O.S.E. and Ollama bound to loopback, protect the bearer token, avoid running the bridge as root, and do not use Tailscale Funnel. The bridge sends alerts only to its hardcoded local HTTP endpoint.
