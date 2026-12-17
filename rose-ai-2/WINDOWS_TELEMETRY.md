# Windows Laptop Telemetry → R.O.S.E. SOC

This is an **opt-in read-only Windows TCP/UDP connection sensor**. It collects local/remote addresses and ports, connection state, and owning PID using built-in PowerShell commands. It does not capture packet contents, change firewall rules, run scans, or identify remote users.

## 1. Update and start the backend in WSL2

```bash
cd ~/ROSE-AI-2
git switch feature/rose-ai-2-core
git pull --ff-only
cd rose-ai-2
source .venv/bin/activate
# Set the SAME persistent secret on both Windows and WSL; do not commit it.
export ROSE_AI_TOKEN='YOUR_EXISTING_32_PLUS_CHARACTER_TOKEN'
uvicorn core.main:app --host 127.0.0.1 --port 8010
```

Start the dashboard in another WSL terminal:
```bash
cd ~/ROSE-AI-2/rose-ai-2/dashboard
npm run dev
```

## 2. Run sensor from Windows PowerShell

The repository is in WSL; use its Windows UNC path. Open Windows PowerShell and run:

```powershell
$env:ROSE_AI_TOKEN = 'YOUR_EXISTING_32_PLUS_CHARACTER_TOKEN'
$script = '\\wsl.localhost\Ubuntu\home\YOUR_LINUX_USERNAME\ROSE-AI-2\rose-ai-2\sensors\windows_connections.ps1'
Test-Path $script
& $script -Once
& $script -IntervalSeconds 30
```

Replace `Ubuntu` with your distribution name (`wsl -l -q` in Windows PowerShell), and `YOUR_LINUX_USERNAME` with your actual WSL username. If you cloned to a different folder, adjust the path. You may alternatively copy the script into a Windows folder and execute it there. **Do not use `Invoke-Expression` or download arbitrary remote scripts.**

If PowerShell execution policy prevents running the script, inspect it first and use a narrowly scoped, temporary `Process` policy change if permitted by your organization; do not disable machine-wide policy.

Windows-to-WSL `localhost` forwarding typically works with WSL2 NAT mode, but depends on your Windows/WSL networking configuration. If `Test-NetConnection 127.0.0.1 -Port 8010` fails in Windows, first verify the API in WSL with `curl http://127.0.0.1:8010/health`. Do not open the backend to your LAN or internet as a workaround.

The script sends at most 2,000 connection records every 30 seconds by default. Stop with Ctrl+C. It requires the same bearer token as R.O.S.E. and does not persist that token itself.

## 3. View live data

Open dashboard → **Cybersecurity SOC → Windows Live** → **Refresh**. Sensor status is considered online if the most recent snapshot is less than 90 seconds old. This is a heartbeat inferred from snapshot recency, not an independent sensor health probe.

You can also query `GET /soc/windows/latest` with the bearer token. Only the most recent 120 snapshots are retained; each stores connection metadata locally in SQLite. Treat this database as sensitive and limit filesystem access.

## Limitations and next steps

This shows **connection metadata**, not every packet, process name, DNS query, firewall drop, or complete network history. Some sockets may be inaccessible depending on Windows privileges. It does not yet integrate Windows Event Logs, Sysmon, Windows Defender Firewall logging, or ETW; those require additional collectors and permissions. The sensor is manually started and does not survive Windows reboot unless you configure a controlled scheduled task.

For VPN testing, compare traffic before/after connecting and use dedicated DNS/IP leak measurements; a connection list alone cannot prove VPN privacy.

For iPhone access, use the separate private Tailscale Serve instructions in `MOBILE_ACCESS.md`; never expose this sensor or backend publicly.
