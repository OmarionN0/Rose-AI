"""Bounded offline PCAP/PCAPNG metadata inspection. No live capture or execution."""
import base64
import binascii
import ipaddress
import sqlite3
import struct
import time
from collections import Counter
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .main import authorize
from .soc import database

router = APIRouter(prefix="/soc/packets", tags=["Offline packet analysis"], dependencies=[Depends(authorize)])
MAX_BYTES = 4 * 1024 * 1024
MAX_PACKETS = 20000


class CaptureInput(BaseModel):
    filename: str = Field(min_length=1, max_length=160)
    content_base64: str = Field(min_length=1, max_length=5600000)


def frames(raw):
    """Yield (timestamp, linktype, packet) from bounded capture bytes."""
    if len(raw) > MAX_BYTES:
        raise ValueError("Capture exceeds 4 MiB limit")
    if len(raw) < 12:
        raise ValueError("Invalid or truncated capture")
    magic = raw[:4]
    if magic in (b"\\xd4\\xc3\\xb2\\xa1", b"\\xa1\\xb2\\xc3\\xd4",
                 b"\\x4d\\x3c\\xb2\\xa1", b"\\xa1\\xb2\\x3c\\x4d"):
        endian = "<" if magic in (b"\\xd4\\xc3\\xb2\\xa1", b"\\x4d\\x3c\\xb2\\xa1") else ">"
        if len(raw) < 24:
            raise ValueError("Truncated PCAP header")
        linktype = struct.unpack_from(endian + "I", raw, 20)[0]
        pos = 24
        count = 0
        while pos < len(raw):
            if pos + 16 > len(raw):
                raise ValueError("Truncated PCAP record")
            sec, fraction, incl, orig = struct.unpack_from(endian + "IIII", raw, pos)
            pos += 16
            if incl > len(raw) - pos or incl > MAX_BYTES:
                raise ValueError("Invalid PCAP packet length")
            count += 1
            if count > MAX_PACKETS:
                raise ValueError("Too many packets")
            yield sec + fraction / (1e9 if magic in (b"\\x4d\\x3c\\xb2\\xa1", b"\\xa1\\xb2\\x3c\\x4d") else 1e6), linktype, raw[pos:pos + incl]
            pos += incl
        return
    if magic != b"\\x0a\\x0d\\x0d\\x0a":
        raise ValueError("Unsupported capture format")
    pos = 0
    endian = None
    interfaces = []
    count = 0
    while pos < len(raw):
        if pos + 12 > len(raw):
            raise ValueError("Truncated PCAPNG block")
        if raw[pos:pos+4] == magic:
            if pos + 28 > len(raw):
                raise ValueError("Truncated section header")
            bom = raw[pos+8:pos+12]
            endian = "<" if bom == b"\\x4d\\x3c\\x2b\\x1a" else ">" if bom == b"\\x1a\\x2b\\x3c\\x4d" else None
            if endian is None:
                raise ValueError("Invalid PCAPNG byte order")
            interfaces = []
        if endian is None:
            raise ValueError("Missing PCAPNG section")
        kind, length = struct.unpack_from(endian + "II", raw, pos)
        if length < 12 or length % 4 or pos + length > len(raw) or struct.unpack_from(endian + "I", raw, pos+length-4)[0] != length:
            raise ValueError("Invalid PCAPNG block length")
        if kind == 1 and length >= 20:
            interfaces.append(struct.unpack_from(endian + "H", raw, pos+8)[0])
        if kind == 6:
            if length < 32:
                raise ValueError("Truncated enhanced packet")
            iface, hi, lo, incl, orig = struct.unpack_from(endian + "IIIII", raw, pos+8)
            if iface >= len(interfaces) or incl > length - 32:
                raise ValueError("Invalid enhanced packet")
            count += 1
            if count > MAX_PACKETS:
                raise ValueError("Too many packets")
            yield ((hi << 32) | lo) / 1e6, interfaces[iface], raw[pos+28:pos+28+incl]
        pos += length


def decode_packet(linktype, frame):
    if linktype == 1:
        if len(frame) < 14:
            return None
        proto = int.from_bytes(frame[12:14], "big")
        offset = 14
        if proto == 0x8100 and len(frame) >= 18:
            proto = int.from_bytes(frame[16:18], "big")
            offset = 18
        if proto not in (0x0800, 0x86DD):
            return None
        frame = frame[offset:]
    elif linktype not in (101,):
        return None
    if not frame:
        return None
    version = frame[0] >> 4
    if version == 4 and len(frame) >= 20:
        header = (frame[0] & 15) * 4
        if header < 20 or len(frame) < header:
            return None
        protocol = frame[9]
        src = str(ipaddress.IPv4Address(frame[12:16]))
        dst = str(ipaddress.IPv4Address(frame[16:20]))
        fragmented = bool(int.from_bytes(frame[6:8], "big") & 0x1fff)
        payload = frame[header:]
    elif version == 6 and len(frame) >= 40:
        protocol = frame[6]
        src = str(ipaddress.IPv6Address(frame[8:24]))
        dst = str(ipaddress.IPv6Address(frame[24:40]))
        fragmented = False
        payload = frame[40:]
    else:
        return None
    name = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}.get(protocol, "other")
    sport = dport = None
    syn = False
    if not fragmented and protocol in (6, 17) and len(payload) >= (20 if protocol == 6 else 8):
        sport, dport = struct.unpack_from("!HH", payload)
        syn = protocol == 6 and bool(payload[13] & 2) and not bool(payload[13] & 16)
    return {"source": src, "destination": dst, "protocol": name,
            "source_port": sport, "destination_port": dport, "syn_only": syn}


def analyze(raw):
    protocols = Counter()
    sources = Counter()
    destinations = Counter()
    syn_sources = Counter()
    dns_queries = 0
    total = 0
    first = last = None
    for stamp, link, frame in frames(raw):
        total += 1
        first = stamp if first is None else min(first, stamp)
        last = stamp if last is None else max(last, stamp)
        decoded = decode_packet(link, frame)
        if decoded is None:
            protocols["unparsed"] += 1
            continue
        proto = decoded["protocol"]
        protocols[proto] += 1
        sources[decoded["source"]] += 1
        destinations[decoded["destination"]] += 1
        if decoded["syn_only"]:
            syn_sources[decoded["source"]] += 1
        if proto in ("udp", "tcp") and decoded["destination_port"] == 53:
            dns_queries += 1
    duration = max((last or 0) - (first or 0), 0)
    findings = []
    for ip, n in syn_sources.items():
        if n >= 100 and (duration == 0 or n / max(duration, 1) >= 20):
            findings.append({"kind": "syn_volume_observation", "source": ip,
                             "count": n, "severity": "medium",
                             "explanation": "Elevated SYN-only packet count in this capture; not a verified attack."})
    return {"packet_count": total, "duration_seconds": round(duration, 3),
            "protocols": dict(protocols), "top_sources": sources.most_common(10),
            "top_destinations": destinations.most_common(10),
            "dns_destination_port_53_packets": dns_queries,
            "findings": findings, "capture_active": False,
            "note": "Offline metadata analysis only. Unparsed traffic and capture truncation limit conclusions."}


@router.post("/analyze")
def analyze_capture(payload: CaptureInput):
    if not payload.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(422, "Expected .pcap or .pcapng")
    try:
        raw = base64.b64decode(payload.content_base64, validate=True)
        result = analyze(raw)
    except (binascii.Error, ValueError, struct.error) as exc:
        raise HTTPException(422, str(exc))
    with database() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS packet_analyses (
            id INTEGER PRIMARY KEY, created REAL NOT NULL, filename TEXT NOT NULL,
            summary TEXT NOT NULL)""")
        import json
        cursor = db.execute("INSERT INTO packet_analyses(created,filename,summary) VALUES(?,?,?)",
                            (time.time(), payload.filename.split("/")[-1].split("\\\\")[-1], json.dumps(result)))
    return {"id": cursor.lastrowid, **result}


@router.get("/history")
def history(limit: int = 20):
    import json
    with database() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS packet_analyses (
            id INTEGER PRIMARY KEY, created REAL NOT NULL, filename TEXT NOT NULL,
            summary TEXT NOT NULL)""")
        rows = db.execute("SELECT id,created,filename,summary FROM packet_analyses ORDER BY id DESC LIMIT ?",
                          (max(1, min(limit, 100)),)).fetchall()
    return {"analyses": [{"id": id, "created": created, "filename": filename, **json.loads(summary)}
                         for id, created, filename, summary in rows]}
