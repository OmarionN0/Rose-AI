"""Same-origin mobile gateway. Serve built PWA over a private Tailscale HTTPS endpoint.

Build dashboard first: cd dashboard && npm ci && npm run build
Run: uvicorn core.mobile:app --host 127.0.0.1 --port 8010
Never expose port 8010 publicly. Tailscale Serve terminates HTTPS.
"""
from pathlib import Path
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from .main import app as api

DIST = Path(__file__).resolve().parents[1] / "dashboard" / "dist"
if not (DIST / "index.html").is_file():
    raise RuntimeError("Dashboard build missing. Run: cd rose-ai-2/dashboard && npm ci && npm run build")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/api", api)
app.mount("/", StaticFiles(directory=str(DIST), html=True), name="dashboard")
