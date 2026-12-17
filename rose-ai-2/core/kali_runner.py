"""Restricted Kali WSL2 diagnostic integration. No arbitrary shell execution."""
import ipaddress
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .main import authorize
from .soc import database

router = APIRouter(prefix="/soc/kali", tags=["Kali Security Lab"], dependencies=[Depends(authorize)])
WSL = "/mnt/c/Windows/System32/wsl.exe"
TIMEOUT = 45


def permitted_target(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise HTTPException(422, "Use a literal IPv4 or IPv6 address, not a hostname")
    if address.is_loopback:
        return str(address)
    # No remote scans by default. Configure exact owned hosts/CIDRs explicitly.
    configured = os.getenv("ROSE_KALI_ALLOWED_CIDRS", "")
    networks = []
    for entry in configured.split(","):
        if entry.strip():
            try:
                networks.append(ipaddress.ip_network(entry.strip(), strict=False))
            except ValueError:
                raise HTTPException(503, "Invalid ROSE_KALI_ALLOWED_CIDRS configuration")
    if not any(address in network for network in networks):
        raise HTTPException(403, "Target is not in the configured authorized scope")
    if address.is_multicast or address.is_unspecified or address.is_reserved:
        raise HTTPException(403, "Unsupported scan target")
    return str(address)


def execute(args: list[str], timeout: int = TIMEOUT):
    if not os.path.isfile(WSL):
        raise HTTPException(503, "Windows WSL interoperability unavailable")
    try:
        return subprocess.run(
            [WSL, "-d", "kali-linux", "--cd", "/", "--", *args],
            capture_output=True, text=True, timeout=timeout, check=False,
            stdin=subprocess.DEVNULL, env={**os.environ, "WSLENV": ""},
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(504, "Kali command timed out")
    except OSError:
        raise HTTPException(503, "Unable to start Kali via WSL")


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS kali_scans (
        id INTEGER PRIMARY KEY, created REAL NOT NULL, target TEXT NOT NULL,
        status TEXT NOT NULL, results TEXT NOT NULL)""")


@router.get("/status")
def status():
    result = execute(["nmap", "--version"], timeout=12)
    return {"available": result.returncode == 0,
            "version": result.stdout.splitlines()[0][:120] if result.returncode == 0 else None,
            "note": "Kali runs separately under WSL2. Active scans require explicit authorized scope."}


class ScanRequest(BaseModel):
    target: str = Field(min_length=2, max_length=64)


@router.post("/scan")
def scan(payload: ScanRequest):
    target = permitted_target(payload.target)
    # TCP connect scan, service version probes, bounded common ports, no DNS.
    result = execute(["nmap", "-sT", "-sV", "--version-light", "-Pn",
                      "-n", "--top-ports", "20", "--host-timeout", "30s",
                      "-oX", "-", target])
    if result.returncode != 0:
        raise HTTPException(502, "Kali Nmap scan failed; check Kali and network access")
    if len(result.stdout) > 500_000:
        raise HTTPException(502, "Nmap output exceeded size limit")
    try:
        root = ET.fromstring(result.stdout)
        ports = []
        for port in root.findall(".//host/ports/port")[:100]:
            state = port.find("state")
            service = port.find("service")
            ports.append({"protocol": port.get("protocol"), "port": int(port.get("portid")),
                          "state": state.get("state") if state is not None else "unknown",
                          "service": service.get("name", "") if service is not None else "",
                          "product": service.get("product", "")[:100] if service is not None else ""})
    except (ET.ParseError, ValueError, TypeError):
        raise HTTPException(502, "Could not parse Kali Nmap output")
    import json
    now = time.time()
    summary = {"target": target, "ports": ports, "scanned_at": now,
               "note": "Open ports and service guesses are observations, not vulnerability findings."}
    with database() as db:
        initialize(db)
        cursor = db.execute("INSERT INTO kali_scans(created,target,status,results) VALUES(?,?,?,?)",
                            (now, target, "completed", json.dumps(summary)))
    return {"id": cursor.lastrowid, **summary}


@router.get("/history")
def history(limit: int = 20):
    import json
    with database() as db:
        initialize(db)
        rows = db.execute("SELECT id,results FROM kali_scans ORDER BY id DESC LIMIT ?",
                          (max(1, min(limit, 50)),)).fetchall()
    return {"scans": [{"id": row[0], **json.loads(row[1])} for row in rows]}
