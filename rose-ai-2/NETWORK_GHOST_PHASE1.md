# Phase 1: Passive Network Discovery and Ghost Detection

The endpoints below reuse the existing bearer-token authentication. Local development may use `ROSE_DEV_NO_AUTH=true` only with the existing loopback-client restriction and a backend bound to `127.0.0.1`.

## Endpoints

- `GET /soc/network/local`: reads Ubuntu WSL2 interfaces and default IPv4 routes with fixed `ip -j` commands. No network probing, public IP lookup, or allowlist changes.
- `GET /soc/ghost/assessment`: reviews stored Windows neighbor observations, joins manually trusted device labels, and flags historical IP/MAC identity changes. These signals are **not** verified attacks.

The dashboard provides **Network Discovery** and **Ghost Detection** tabs under Cybersecurity SOC. Click **Refresh observations** to load results. Windows devices appear only if the existing Windows telemetry sensor has populated its device inventory.

## Start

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

## Security boundaries

These endpoints are read-only, make no outbound requests, and cannot modify scan scope. No active target is accepted, so out-of-scope active probing is impossible through these endpoints. Existing active Kali scanning retains its independent explicit CIDR allowlist. No approval or kill-switch code was changed.

## Limitations

- The network endpoint describes Ubuntu WSL2, not necessarily Windows or Kali interfaces.
- Windows device inventory depends on the existing sensor; WSL2 cannot necessarily observe physical LAN traffic.
- Identity conflicts may reflect DHCP reassignment, randomized MACs, or ordinary multi-address configurations.
- No active discovery, packet sniffing, spoofing or traffic generation is included in this phase.
