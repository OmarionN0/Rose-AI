"""Read-only SOC intelligence tools. No packet interception, firewall mutations or arbitrary scans."""
import ipaddress
import json
import socket
import sqlite3
import time
from typing import Literal
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .main import authorize

router = APIRouter(prefix="/soc", tags=["SOC"], dependencies=[Depends(authorize)])
DB = Path.home() / ".rose-ai-2" / "soc-events.sqlite3"

@contextmanager
def database():
    DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB, timeout=15)
    try:
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, created REAL NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, summary TEXT NOT NULL)")
        with conn:
            yield conn
    finally:
        conn.close()

class IPQuery(BaseModel):
    address: str = Field(min_length=2, max_length=64)

@router.post("/ip")
def inspect_ip(q: IPQuery):
    try:
        addr = ipaddress.ip_address(q.address.strip())
    except ValueError:
        raise HTTPException(422, "Invalid IPv4 or IPv6 address")
    return {"address": str(addr), "version": addr.version, "private": addr.is_private, "global": addr.is_global, "loopback": addr.is_loopback, "link_local": addr.is_link_local, "multicast": addr.is_multicast, "reserved": addr.is_reserved, "classification": "public" if addr.is_global else "non-public", "note": "Offline address classification; no remote lookup or probing performed."}

class Event(BaseModel):
    category: str = Field(min_length=1, max_length=40)
    severity: str = Field(pattern="^(info|low|medium|high|critical)$")
    source: str = Field(default="", max_length=120)
    destination: str = Field(default="", max_length=120)
    summary: str = Field(min_length=1, max_length=600)

@router.post("/events", status_code=201)
def record_event(event: Event):
    # Explicit ingestion only; the server does not capture traffic.
    with database() as db:
        cursor = db.execute("INSERT INTO events(created,category,severity,source,destination,summary) VALUES(?,?,?,?,?,?)", (time.time(), event.category, event.severity, event.source, event.destination, event.summary))
        return {"id": cursor.lastrowid, "stored": True}

@router.get("/events")
def list_events(limit: int = 50):
    limit = max(1, min(limit, 200))
    with database() as db:
        rows = db.execute("SELECT id,created,category,severity,source,destination,summary FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(zip(("id","created","category","severity","source","destination","summary"), row)) for row in rows]

class Rule(BaseModel):
    protocol: str = Field(pattern="^(tcp|udp)$")
    port: int = Field(ge=1, le=65535)
    direction: str = Field(pattern="^(inbound|outbound)$")
    expected: str = Field(pattern="^(allow|deny)$")
    observed: str = Field(pattern="^(allow|deny|unknown)$")

@router.post("/firewall/evaluate")
def evaluate_rule(rule: Rule):
    return {"match": None if rule.observed == "unknown" else rule.expected == rule.observed, "status": "not_tested" if rule.observed == "unknown" else ("pass" if rule.expected == rule.observed else "mismatch"), "note": "Compares supplied expectations and observations only; does not change firewall rules or probe ports."}

class VPNObservation(BaseModel):
    tunnel_up: bool
    public_ip_before: str = Field(min_length=2, max_length=64)
    public_ip_after: str = Field(min_length=2, max_length=64)
    dns_resolvers: list[str] = Field(default_factory=list, max_length=16)

@router.post("/vpn/evaluate")
def evaluate_vpn(v: VPNObservation):
    try:
        before, after = ipaddress.ip_address(v.public_ip_before), ipaddress.ip_address(v.public_ip_after)
        resolvers = [str(ipaddress.ip_address(s)) for s in v.dns_resolvers]
    except ValueError:
        raise HTTPException(422, "Invalid IP address")
    return {"tunnel_up": v.tunnel_up, "public_ip_changed": before != after, "dns_resolvers": resolvers, "assessment": "manual_review", "note": "IP change is not proof of VPN security. DNS routing and leak tests require independent authorized measurements."}

class Flow(BaseModel):
    source: str
    destination: str
    protocol: str = Field(max_length=30)
    bytes: int = Field(ge=0)

class FlowBatch(BaseModel):
    flows: list[Flow] = Field(max_length=1000)

@router.post("/traffic/summarize")
def summarize_flows(batch: FlowBatch):
    protocols = Counter()
    destinations = Counter()
    total = 0
    for flow in batch.flows:
        try:
            ipaddress.ip_address(flow.source)
            ipaddress.ip_address(flow.destination)
        except ValueError:
            raise HTTPException(422, "Flows require valid source and destination IPs")
        protocols[flow.protocol.lower()] += 1
        destinations[flow.destination] += flow.bytes
        total += flow.bytes
    return {"flow_count": len(batch.flows), "total_bytes": total, "protocols": dict(protocols.most_common(15)), "top_destinations_by_bytes": [{"ip": ip, "bytes": n} for ip, n in destinations.most_common(10)], "note": "Summarizes supplied flow records only. No live sniffing or packet interception."}

@router.get("/overview")
def overview():
    with database() as db:
        rows = db.execute("SELECT severity,COUNT(*) FROM events GROUP BY severity").fetchall()
        count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {"events": count, "by_severity": dict(rows), "capture_active": False, "firewall_control_active": False, "vpn_monitor_active": False, "mode": "read_only_manual_ingestion"}

# Ingest Suricata EVE alerts from an explicitly configured local sensor.
# This endpoint accepts normalized records, not commands or scan requests.
class SensorAlert(BaseModel):
    sensor: str = Field(min_length=1, max_length=80)
    signature: str = Field(min_length=1, max_length=400)
    source: str = Field(default="", max_length=120)
    destination: str = Field(default="", max_length=120)
    severity: str = Field(pattern="^(info|low|medium|high|critical)$")
    signature_id: int | None = Field(default=None, ge=0)
    observed_at: float | None = None

class SensorBatch(BaseModel):
    alerts: list[SensorAlert] = Field(min_length=1, max_length=250)

@router.post("/sensor/alerts", status_code=201)
def ingest_sensor_alerts(batch: SensorBatch):
    now = time.time()
    values = []
    for alert in batch.alerts:
        if alert.observed_at is not None and not (0 < alert.observed_at <= now + 300):
            raise HTTPException(422, "Invalid observation timestamp")
        for address in (alert.source, alert.destination):
            if address:
                try:
                    ipaddress.ip_address(address)
                except ValueError:
                    raise HTTPException(422, "Sensor addresses must be valid IPs")
        summary = f"[{alert.sensor}] {alert.signature}"
        if alert.signature_id is not None:
            summary += f" (SID {alert.signature_id})"
        values.append((alert.observed_at or now, "suricata", alert.severity, alert.source, alert.destination, summary[:600]))
    with database() as db:
        db.executemany("INSERT INTO events(created,category,severity,source,destination,summary) VALUES(?,?,?,?,?,?)", values)
    return {"ingested": len(values), "source": "suricata", "note": "Alerts ingested from a configured sensor; no active scanning or blocking."}

@router.get("/sensor/status")
def sensor_status():
    with database() as db:
        latest = db.execute("SELECT MAX(created),COUNT(*) FROM events WHERE category='suricata'").fetchone()
    return {"sensor_alerts": latest[1], "last_alert_at": latest[0], "sensor_connected": None, "note": "Alert receipt does not establish current sensor connectivity."}

# Windows host telemetry is submitted by a separately started, opt-in collector.
class WindowsConnection(BaseModel):
    protocol: Literal["tcp", "udp"]
    local_address: str = Field(max_length=64)
    local_port: int = Field(ge=0, le=65535)
    remote_address: str = Field(default="", max_length=64)
    remote_port: int = Field(default=0, ge=0, le=65535)
    state: str = Field(default="", max_length=40)
    pid: int = Field(ge=0)
    process_name: str = Field(default="", max_length=160)
    remote_hostname: str = Field(default="", max_length=255)

class WindowsNeighbor(BaseModel):
    address: str = Field(max_length=64)
    mac_address: str = Field(max_length=64)
    hostname: str = Field(default="", max_length=255)
    interface_index: int = Field(ge=0)

class WindowsSnapshot(BaseModel):
    hostname: str = Field(min_length=1, max_length=120)
    collected_at: float = Field(gt=0)
    connections: list[WindowsConnection] = Field(max_length=2000)
    neighbors: list[WindowsNeighbor] = Field(default_factory=list, max_length=100)

@router.post("/windows/snapshot", status_code=201)
def windows_snapshot(snapshot: WindowsSnapshot):
    now = time.time()
    if abs(now - snapshot.collected_at) > 600:
        raise HTTPException(422, "Snapshot timestamp must be within ten minutes")
    for conn in snapshot.connections:
        for address in (conn.local_address, conn.remote_address):
            if address and address not in ("*", "0.0.0.0"):
                try:
                    ipaddress.ip_address(address.split("%")[0])
                except ValueError:
                    raise HTTPException(422, "Connection address must be a valid IP")
    for neighbor in snapshot.neighbors:
        if not neighbor.mac_address.strip():
            raise HTTPException(422, "Neighbor MAC must not be empty")
        try:
            addr = ipaddress.ip_address(neighbor.address.split("%")[0])
        except ValueError:
            raise HTTPException(422, "Neighbor address must be a valid IP")
        if not (addr.is_private or addr.is_link_local):
            raise HTTPException(422, "Neighbor addresses must be local")
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS windows_snapshots (id INTEGER PRIMARY KEY, collected REAL NOT NULL, hostname TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS windows_devices (address TEXT NOT NULL, mac TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '', first_seen REAL NOT NULL, last_seen REAL NOT NULL, observations INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(address,mac))")
        db.execute("CREATE TABLE IF NOT EXISTS windows_baseline (process TEXT NOT NULL, remote TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL, observations INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(process,remote))")
        db.execute("CREATE TABLE IF NOT EXISTS windows_anomalies (id INTEGER PRIMARY KEY, created REAL NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, description TEXT NOT NULL)")
        existing_devices = db.execute("SELECT COUNT(*) FROM windows_devices").fetchone()[0]
        existing_devices += db.execute("SELECT COUNT(*) FROM windows_snapshots").fetchone()[0] > 0
        existing_baselines = db.execute("SELECT COUNT(*) FROM windows_baseline").fetchone()[0]
        existing_baselines += db.execute("SELECT COUNT(*) FROM windows_snapshots").fetchone()[0] > 0
        for neighbor in {(n.address,n.mac_address):n for n in snapshot.neighbors}.values():
            # Address+MAC identifies a cached neighbor, not necessarily a physical device.
            previous = db.execute("SELECT 1 FROM windows_devices WHERE address=? AND mac=?", (neighbor.address, neighbor.mac_address)).fetchone()
            if not previous and existing_devices:
                db.execute("INSERT INTO windows_anomalies(created,kind,subject,description) VALUES(?,?,?,?)", (now,"new_neighbor",neighbor.address,"New IP/MAC pair observed in Windows neighbor cache; verify against your network inventory."))
            db.execute("INSERT INTO windows_devices(address,mac,hostname,first_seen,last_seen,observations) VALUES(?,?,?,?,?,1) ON CONFLICT(address,mac) DO UPDATE SET last_seen=excluded.last_seen,observations=observations+1,hostname=CASE WHEN excluded.hostname!='' THEN excluded.hostname ELSE hostname END", (neighbor.address,neighbor.mac_address,neighbor.hostname,now,now))
        seen_pairs = set()
        for conn in snapshot.connections:
            if conn.state.lower() != "established" or not conn.remote_address:
                continue
            try:
                if not ipaddress.ip_address(conn.remote_address.split("%")[0]).is_global:
                    continue
            except ValueError:
                continue
            pair = ((conn.process_name or f"PID:{conn.pid}").lower(),conn.remote_address)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            previous = db.execute("SELECT 1 FROM windows_baseline WHERE process=? AND remote=?", pair).fetchone()
            if not previous and existing_baselines:
                db.execute("INSERT INTO windows_anomalies(created,kind,subject,description) VALUES(?,?,?,?)", (now,"new_destination",pair[0],f"First observed connection to {pair[1]} for this process. This is not proof of malicious activity."))
            db.execute("INSERT INTO windows_baseline(process,remote,first_seen,last_seen,observations) VALUES(?,?,?,?,1) ON CONFLICT(process,remote) DO UPDATE SET last_seen=excluded.last_seen,observations=observations+1", (*pair,now,now))
        # Conservative high-signal rules: report once per process/port/remote in a
        # 24-hour window. A matching port is an investigation lead, not a verdict.
        db.execute("""CREATE TABLE IF NOT EXISTS windows_detection_cooldowns (
            fingerprint TEXT PRIMARY KEY, last_alert REAL NOT NULL)""")
        sensitive_ports = {21,23,445,3389,5900}
        seen_rules = set()
        for conn in snapshot.connections:
            state = conn.state.lower()
            proc = (conn.process_name or f"PID:{conn.pid}").lower()
            remote = conn.remote_address.split("%")[0]
            local = conn.local_address.split("%")[0]
            rule = None
            subject = proc
            if state in ("listen","listening") and conn.local_port in sensitive_ports and local not in ("127.0.0.1","::1"):
                rule = ("sensitive_listener", f"{proc}:{conn.local_port}", f"{proc} listens on {local}:{conn.local_port}. Check whether remote access/file sharing is expected and firewall-restricted.")
            elif state == "established" and conn.remote_port in (23,2323):
                try:
                    is_public = ipaddress.ip_address(remote).is_global
                except ValueError:
                    is_public = False
                if is_public:
                    rule = ("outbound_telnet", f"{proc}:{remote}:{conn.remote_port}", f"{proc} connected to {remote}:{conn.remote_port}, commonly associated with unencrypted remote access. Verify the destination.")
            if rule is None:
                continue
            kind, fingerprint, description = rule
            key = f"{snapshot.hostname}:{kind}:{fingerprint}"
            if key in seen_rules:
                continue
            seen_rules.add(key)
            previous = db.execute("SELECT last_alert FROM windows_detection_cooldowns WHERE fingerprint=?", (key,)).fetchone()
            if previous is None or now-previous[0] >= 86400:
                db.execute("INSERT INTO windows_anomalies(created,kind,subject,description) VALUES(?,?,?,?)", (now,kind,subject,description))
                db.execute("INSERT INTO windows_detection_cooldowns(fingerprint,last_alert) VALUES(?,?) ON CONFLICT(fingerprint) DO UPDATE SET last_alert=excluded.last_alert", (key,now))
        db.execute("DELETE FROM windows_detection_cooldowns WHERE last_alert < ?", (now-30*86400,))
        db.execute("DELETE FROM windows_anomalies WHERE id NOT IN (SELECT id FROM windows_anomalies ORDER BY id DESC LIMIT 500)")
        # Bound long-lived baseline tables and prune orphaned triage records.
        db.execute("DELETE FROM windows_baseline WHERE last_seen < ?", (now-90*86400,))
        db.execute("DELETE FROM windows_devices WHERE last_seen < ?", (now-90*86400,))
        db.execute("""CREATE TABLE IF NOT EXISTS alert_triage (
            observation_id INTEGER PRIMARY KEY, status TEXT NOT NULL,
            note TEXT NOT NULL, updated REAL NOT NULL)""")
        db.execute("DELETE FROM alert_triage WHERE observation_id NOT IN (SELECT id FROM windows_anomalies)")
        db.execute("INSERT INTO windows_snapshots(collected,hostname,payload) VALUES(?,?,?)", (snapshot.collected_at, snapshot.hostname, snapshot.model_dump_json()))
        db.execute("DELETE FROM windows_snapshots WHERE id NOT IN (SELECT id FROM windows_snapshots ORDER BY id DESC LIMIT 120)")
    return {"stored": True, "connections": len(snapshot.connections)}

@router.get("/windows/latest")
def windows_latest():
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS windows_snapshots (id INTEGER PRIMARY KEY, collected REAL NOT NULL, hostname TEXT NOT NULL, payload TEXT NOT NULL)")
        row = db.execute("SELECT payload FROM windows_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return {"connected": False, "reason": "No Windows snapshots received"}
    data = json.loads(row[0])
    age = max(0, time.time() - data["collected_at"])
    return {"connected": age < 90, "age_seconds": round(age), "hostname": data["hostname"], "collected_at": data["collected_at"], "connection_count": len(data["connections"]), "connections": data["connections"][:200], "truncated": len(data["connections"]) > 200, "neighbors": data.get("neighbors", []), "device_note": "Neighbor entries come from the local OS cache; MAC addresses are not reliable device names and may be randomized."}

# Conservative, explainable connection observations; never treat a heuristic as proof of compromise.
@router.get("/windows/assessment")
def windows_assessment():
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS windows_snapshots (id INTEGER PRIMARY KEY, collected REAL NOT NULL, hostname TEXT NOT NULL, payload TEXT NOT NULL)")
        row = db.execute("SELECT payload FROM windows_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return {"connected": False, "findings": [], "note": "No snapshot received."}
    snapshot = json.loads(row[0])
    age = max(0, time.time() - snapshot["collected_at"])
    findings = []
    seen = set()
    for conn in snapshot["connections"]:
        pid = conn["pid"]
        name = conn.get("process_name") or f"PID {pid}"
        state = conn.get("state", "").lower()
        port = conn["local_port"]
        local = conn["local_address"].split("%")[0]
        remote = conn.get("remote_address", "").split("%")[0]
        remote_port = conn.get("remote_port", 0)
        if state == "listen" and port in (21, 23, 445, 3389, 5900) and local not in ("127.0.0.1", "::1"):
            key = ("service", pid, port)
            if key not in seen:
                findings.append({"severity": "review", "rule": "Sensitive listening service", "process": name, "pid": pid, "destination": f"{local}:{port}", "explanation": "A service is listening on a port commonly used for remote access or file sharing. Confirm it is expected and firewall-restricted."})
                seen.add(key)
        if state == "established" and remote and remote_port in (23, 2323):
            try:
                public = ipaddress.ip_address(remote).is_global
            except ValueError:
                public = False
            key = ("telnet", pid, remote, remote_port)
            if public and key not in seen:
                findings.append({"severity": "review", "rule": "Unencrypted remote-service port", "process": name, "pid": pid, "destination": f"{remote}:{remote_port}", "explanation": "Outbound traffic uses a port commonly associated with unencrypted Telnet. Verify the application and destination."})
                seen.add(key)
    return {"connected": age < 90, "age_seconds": round(age), "hostname": snapshot["hostname"], "inspected": len(snapshot["connections"]), "findings": findings[:100], "finding_count": len(findings), "note": "Rule-based observations only. Not malware verdicts; absence of findings does not prove safety."}

@router.get("/windows/devices")
def windows_devices():
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS windows_devices (address TEXT NOT NULL, mac TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '', first_seen REAL NOT NULL, last_seen REAL NOT NULL, observations INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(address,mac))")
        rows = db.execute("SELECT address,mac,hostname,first_seen,last_seen,observations FROM windows_devices ORDER BY last_seen DESC LIMIT 200").fetchall()
    return {"devices": [dict(zip(("address","mac","hostname","first_seen","last_seen","observations"), row)) for row in rows], "note": "Passive neighbor cache inventory; IP/MAC changes, virtual interfaces and randomized addresses may produce duplicate devices."}

@router.get("/windows/anomalies")
def windows_anomalies(limit: int = 50):
    limit = max(1,min(limit,100))
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS windows_anomalies (id INTEGER PRIMARY KEY, created REAL NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, description TEXT NOT NULL)")
        rows = db.execute("SELECT id,created,kind,subject,description FROM windows_anomalies ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return {"observations": [dict(zip(("id","created","kind","subject","description"), row)) for row in rows], "note": "First-seen observations only, not threat verdicts. The first snapshot initializes the baseline."}

@router.get("/windows/history")
def windows_history(limit: int = 30):
    limit = max(1,min(limit,120))
    with database() as db:
        db.execute("CREATE TABLE IF NOT EXISTS windows_snapshots (id INTEGER PRIMARY KEY, collected REAL NOT NULL, hostname TEXT NOT NULL, payload TEXT NOT NULL)")
        rows = db.execute("SELECT collected,hostname,payload FROM windows_snapshots ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return {"snapshots": [{"collected_at": t, "hostname": host, "connection_count": len(json.loads(payload).get("connections", [])), "neighbor_count": len(json.loads(payload).get("neighbors", []))} for t,host,payload in reversed(rows)], "note": "Last 120 snapshots retained; counts are connection records, not threat counts."}
