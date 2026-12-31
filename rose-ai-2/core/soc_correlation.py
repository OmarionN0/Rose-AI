"""Explicit device baselines and evidence-qualified offline SOC correlation."""
import ipaddress
import json
import time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .main import authorize
from .soc import database
from .soc_intelligence import initialize

router = APIRouter(prefix="/soc/correlation", tags=["SOC correlation"], dependencies=[Depends(authorize)])


def setup(db):
    initialize(db)
    db.execute("""CREATE TABLE IF NOT EXISTS device_baselines (
        mac TEXT PRIMARY KEY, address TEXT NOT NULL, alias TEXT NOT NULL DEFAULT '',
        recorded REAL NOT NULL, note TEXT NOT NULL DEFAULT '')""")
    db.execute("""CREATE TABLE IF NOT EXISTS investigation_notes (
        id INTEGER PRIMARY KEY, device_mac TEXT NOT NULL, status TEXT NOT NULL,
        note TEXT NOT NULL, updated REAL NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS packet_analyses (
        id INTEGER PRIMARY KEY, created REAL NOT NULL, filename TEXT NOT NULL,
        summary TEXT NOT NULL)""")


def normalize_mac(value):
    value = value.strip().upper().replace("-", ":")
    parts = value.split(":")
    if len(parts) != 6 or any(len(p) != 2 or any(c not in "0123456789ABCDEF" for c in p) for p in parts):
        raise ValueError("Invalid MAC address")
    return ":".join(parts)


class BaselineInput(BaseModel):
    mac: str = Field(min_length=11, max_length=64)
    address: str = Field(min_length=2, max_length=64)
    alias: str = Field(default="", max_length=80)
    note: str = Field(default="", max_length=300)


@router.post("/baseline")
def set_baseline(payload: BaselineInput):
    try:
        mac = normalize_mac(payload.mac)
        address = str(ipaddress.ip_address(payload.address.strip()))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    with database() as db:
        setup(db)
        # A baseline is a human assertion, not automatically inferred trust.
        db.execute("""INSERT INTO device_baselines(mac,address,alias,recorded,note)
            VALUES(?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET
            address=excluded.address,alias=excluded.alias,recorded=excluded.recorded,note=excluded.note""",
            (mac,address,payload.alias.strip(),time.time(),payload.note.strip()))
    return {"saved": True, "mac": mac, "address": address, "verified": False,
            "note": "Manually recorded baseline, not verified ownership or trust."}


class InvestigationInput(BaseModel):
    mac: str = Field(min_length=11, max_length=64)
    status: str = Field(pattern="^(open|investigating|resolved|dismissed)$")
    note: str = Field(default="", max_length=500)


@router.post("/investigation")
def record_investigation(payload: InvestigationInput):
    try:
        mac = normalize_mac(payload.mac)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    with database() as db:
        setup(db)
        cursor = db.execute("""INSERT INTO investigation_notes(device_mac,status,note,updated)
            VALUES(?,?,?,?)""", (mac,payload.status,payload.note.strip(),time.time()))
    return {"id": cursor.lastrowid, "saved": True, "mac": mac, "status": payload.status}


def correlate(baselines, observations, analyses, investigations=()):
    by_address = {}
    for mac, address, alias, recorded, note in baselines:
        by_address.setdefault(address, []).append({"mac": mac, "alias": alias})
    findings = []
    for address, mac, last_seen in observations:
        try:
            canonical = normalize_mac(mac)
        except ValueError:
            continue
        matches = [row for row in baselines if row[0] == canonical]
        if matches and matches[0][1] != address:
            findings.append({"kind":"baseline_address_difference", "address":address,
                             "mac":canonical, "severity":"info", "evidence":"windows_neighbor_history",
                             "explanation":"Observed IP differs from manually recorded baseline; DHCP or network changes may explain this."})
    packet_links = []
    for analysis_id, created, filename, summary in analyses:
        try:
            parsed = json.loads(summary)
        except (ValueError, TypeError):
            continue
        ips = set()
        for key in ("top_sources","top_destinations"):
            for entry in parsed.get(key, [])[:10]:
                if isinstance(entry, (list,tuple)) and entry and isinstance(entry[0],str):
                    ips.add(entry[0])
        for address in sorted(ips):
            identities = by_address.get(address, [])
            packet_links.append({"analysis_id":analysis_id,"filename":filename,
                                 "address":address,"baseline_candidates":identities,
                                 "identity_verified":False,
                                 "evidence":"offline_packet_ip_and_manual_baseline",
                                 "explanation":"IP matched a manual baseline; capture does not establish physical device identity."})
    return {"baselines":[{"mac":m,"address":a,"alias":alias,"recorded":t,"note":note}
                         for m,a,alias,t,note in baselines],
            "findings":findings, "packet_links":packet_links,
            "investigations":[{"id":i,"mac":m,"status":s,"note":n,"updated":t}
                              for i,m,s,n,t in investigations],
            "note":"Correlation is suggestive, not verified attribution or compromise. No active network operations."}


@router.get("/overview")
def overview():
    with database() as db:
        setup(db)
        baselines = db.execute("SELECT mac,address,alias,recorded,note FROM device_baselines ORDER BY mac LIMIT 500").fetchall()
        db.execute("""CREATE TABLE IF NOT EXISTS windows_devices (
            address TEXT NOT NULL, mac TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '',
            first_seen REAL NOT NULL, last_seen REAL NOT NULL, observations INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(address,mac))""")
        observations = db.execute("SELECT address,mac,last_seen FROM windows_devices ORDER BY last_seen DESC LIMIT 500").fetchall()
        analyses = db.execute("SELECT id,created,filename,summary FROM packet_analyses ORDER BY id DESC LIMIT 20").fetchall()
        investigations = db.execute("SELECT id,device_mac,status,note,updated FROM investigation_notes ORDER BY id DESC LIMIT 100").fetchall()
    return correlate(baselines,observations,analyses,investigations)
