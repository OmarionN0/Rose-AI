# Secure iPhone access (Tailscale + PWA)

The mobile gateway serves the built React dashboard and authenticated FastAPI API on **one origin**. API routes remain behind the existing 32+ character bearer token. The PWA caches only a minimal public shell, never API responses or chats.

## 1. Build the frontend in WSL Ubuntu
```bash
cd ~/ROSE-AI-2
git switch feature/rose-ai-2-core
git pull --ff-only
cd rose-ai-2/dashboard
npm ci
npm run build
```

## 2. Start Ollama and the mobile gateway (WSL)
In your existing Python environment, export a **persistent** random secret (do not commit or paste it in chats). Reusing a different token on every launch will require entering the new token on the phone.

```bash
cd ~/ROSE-AI-2/rose-ai-2
source .venv/bin/activate
export ROSE_AI_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export ROSE_OLLAMA_MODEL=qwen3:4b
uvicorn core.mobile:app --host 127.0.0.1 --port 8010
```
Keep the laptop, WSL session, Ollama and this server running. Confirm locally: `curl http://127.0.0.1:8010/api/health`. The API requires the bearer token for chat and approvals.

## 3. Install Tailscale in the SAME WSL environment
Install Tailscale from its official instructions: https://tailscale.com/download/linux
Then sign in with `sudo tailscale up`. Install Tailscale on the iPhone and sign into the **same tailnet**.

Set up a private HTTPS reverse proxy from the WSL Tailscale node to the local gateway:
```bash
sudo tailscale serve --bg 8010
tailscale serve status
```
Check your installed Tailscale version's `tailscale serve --help` if syntax differs. **Use Tailscale Serve, not Tailscale Funnel**. Serve is restricted to your tailnet; Funnel is publicly reachable. Do not expose ports 8010, 5174, or 11434 on your router, and do not bind Ollama to a public interface.

Tailscale Serve's HTTPS host requires tailnet HTTPS certificates and MagicDNS to be enabled. Open the HTTPS URL reported by `tailscale serve status` in Safari on your iPhone. Verify the page loads over HTTPS before entering your API token.

## 4. Install the iPhone app shortcut
In Safari, open the private HTTPS URL, tap **Share → Add to Home Screen → Add**. The app uses a responsive dashboard and can be launched from the Home Screen.

## Troubleshooting
- **Cannot connect:** Confirm the WSL Tailscale node and iPhone are online in the same tailnet; check `tailscale status`, `tailscale serve status`, and local `curl`.
- **Offline after Windows sleep:** Keep the laptop awake and WSL, Ollama, and the server running.
- **401 unauthorized:** Enter the same `ROSE_AI_TOKEN` used by the server. Do not share it.
- **Image missing:** Put `phoenix-sigil.webp` in `dashboard/public/` and rebuild.
- **Changes not showing:** Rebuild `npm run build` and restart the gateway, then refresh Safari.
- **Security:** Tailnet membership grants network access, not API permission. Restrict tailnet membership, use MFA, keep OS and dependencies patched, and never use Funnel for this service.
