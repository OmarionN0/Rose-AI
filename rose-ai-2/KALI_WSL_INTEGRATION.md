# Kali WSL2 Security Lab

The Kali integration is opt-in and separate from Ubuntu. It uses the Windows WSL launcher at `/mnt/c/Windows/System32/wsl.exe` to invoke Nmap inside the `kali-linux` distribution.

## Prerequisites

1. Install Kali WSL2 and Nmap: `wsl -d kali-linux -- nmap --version`.
2. From Ubuntu verify: `wsl.exe -d kali-linux --cd / -- nmap --version`.
3. Pull the feature branch and restart the FastAPI backend.
4. Keep `ROSE_AI_TOKEN` configured with a long secret as for other SOC routes.

## Scope

By default only loopback IPs can be scanned. To permit specific **owned or explicitly authorized** targets, set `ROSE_KALI_ALLOWED_CIDRS` in the Ubuntu backend environment before starting FastAPI:

```bash
export ROSE_KALI_ALLOWED_CIDRS="192.168.56.10/32"
```

Use the actual IP of a host you are authorized to assess. Avoid allowing entire subnets unless the whole subnet is in scope. Hostnames are deliberately not accepted.

## API

- `GET /soc/kali/status` checks Nmap availability.
- `POST /soc/kali/scan` accepts `{"target":"127.0.0.1"}` and performs a bounded Nmap TCP connect/version scan of 20 common ports.
- `GET /soc/kali/history` returns recent structured scan results from SQLite.

All endpoints require the same bearer token as the rest of R.O.S.E. The dashboard's **Cybersecurity SOC → Kali Security Lab** tab provides an explicit scan confirmation and results view.

## Limitations

- Nmap scanning is active, not passive; do not use it without authorization.
- Kali loopback is **not** Ubuntu's or Windows's loopback.
- WSL2 network isolation, firewalls, or host permissions can affect results.
- This integration does not provide arbitrary Kali shell execution, autonomous penetration testing, vulnerability verdicts, packet capture, or exploitation.
- It has automated mocked-runner tests but requires manual end-to-end validation on your Windows/WSL computer.
