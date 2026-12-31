"""Hybrid IP intelligence: offline address classification, opt-in public geolocation.

No remote host probing, user tracking, or background network requests.
"""
import ipaddress
import json
import os
import urllib.error
import urllib.request
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .main import authorize
from .soc import database

router = APIRouter(prefix="/soc/ip-intelligence", tags=["IP intelligence"], dependencies=[Depends(authorize)])


def classify(value):
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        raise HTTPException(422, "A literal IPv4 or IPv6 address is required")
    return {"address": str(ip), "version": ip.version, "public": ip.is_global,
            "private": ip.is_private, "loopback": ip.is_loopback,
            "link_local": ip.is_link_local, "multicast": ip.is_multicast}


class Lookup(BaseModel):
    address: str = Field(min_length=2, max_length=64)
    online: bool = False


@router.post("/lookup")
def lookup(payload: Lookup):
    result = classify(payload.address)
    result.update({"source": "offline", "location": None,
                   "note": "IP classification is not a physical location or identity."})
    if not payload.online:
        return result
    if os.getenv("ROSE_IP_ONLINE_ENABLED", "").lower() != "true":
        raise HTTPException(403, "External IP lookups are disabled by configuration")
    if not result["public"]:
        raise HTTPException(422, "Only globally routable IPs can be sent for enrichment")
    # HTTPS provider is fixed; IP input is canonicalized and cannot select a host.
    url = "https://ipwho.is/" + result["address"]
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "ROSE-AI-2/1.0"})
        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status != 200 or response.headers.get("Content-Length", "0").isdigit() and int(response.headers.get("Content-Length", "0")) > 16384:
                raise ValueError("Unexpected provider response")
            raw = response.read(16385)
            if len(raw) > 16384:
                raise ValueError("Provider response exceeded limit")
            data = json.loads(raw)
    except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError, OSError) as exc:
        raise HTTPException(502, "IP geolocation provider unavailable") from exc
    if not isinstance(data, dict) or data.get("success") is not True or data.get("ip") != result["address"]:
        raise HTTPException(502, "Provider returned no validated match")
    result["source"] = "online_ipwhois"
    result["location"] = {
        "country": str(data.get("country") or "")[:100],
        "region": str(data.get("region") or "")[:100],
        "city": str(data.get("city") or "")[:100],
        "latitude": data.get("latitude") if isinstance(data.get("latitude"), (int, float)) else None,
        "longitude": data.get("longitude") if isinstance(data.get("longitude"), (int, float)) else None,
        "isp": str((data.get("connection") or {}).get("isp") or "")[:160]
        if isinstance(data.get("connection"), dict) else "",
    }
    result["note"] = ("Approximate provider-derived IP geolocation; may reflect a VPN, "
                      "proxy, carrier or data center, not a person's location.")
    return result


@router.get("/observed")
def observed(limit: int = 50):
    """Read previously ingested IPs; never initiate network discovery."""
    with database() as db:
        rows = db.execute(
            "SELECT source,destination FROM events ORDER BY id DESC LIMIT 500"
        ).fetchall()
    seen = set()
    addresses = []
    for row in rows:
        for value in row:
            try:
                info = classify(value)
            except HTTPException:
                continue
            if info["address"] not in seen:
                seen.add(info["address"])
                addresses.append(info)
            if len(addresses) >= max(1, min(limit, 100)):
                return {"addresses": addresses, "source": "stored_soc_events"}
    return {"addresses": addresses, "source": "stored_soc_events"}
