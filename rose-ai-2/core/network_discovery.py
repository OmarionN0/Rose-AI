"""Passive local interface discovery; no probing or remote lookups."""
import ipaddress
import json
import subprocess
from fastapi import APIRouter, Depends
from .main import authorize

router = APIRouter(prefix="/soc/network", tags=["Network discovery"], dependencies=[Depends(authorize)])


def local_interfaces():
    try:
        proc = subprocess.run(["ip", "-j", "address", "show"], capture_output=True,
                              text=True, timeout=4, check=False)
        if proc.returncode:
            return []
        raw = json.loads(proc.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        return []
    result = []
    for item in raw[:128]:
        addresses = []
        for entry in item.get("addr_info", [])[:64]:
            try:
                interface = ipaddress.ip_interface(
                    f'{entry["local"]}/{entry["prefixlen"]}')
            except (ValueError, KeyError, TypeError):
                continue
            addresses.append({"address": str(interface.ip), "prefix": interface.network.prefixlen,
                              "network": str(interface.network), "family": interface.version,
                              "scope": entry.get("scope", "unknown")})
        result.append({"name": str(item.get("ifname", ""))[:80],
                       "state": str(item.get("operstate", "unknown"))[:32],
                       "mac": str(item.get("address", ""))[:32], "addresses": addresses})
    return result


def local_routes():
    try:
        proc = subprocess.run(["ip", "-j", "route", "show", "default"],
                              capture_output=True, text=True, timeout=4, check=False)
        routes = json.loads(proc.stdout) if proc.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        routes = []
    return [{"gateway": str(r.get("gateway", ""))[:64],
             "interface": str(r.get("dev", ""))[:80]}
            for r in routes[:16] if isinstance(r, dict)]


@router.get("/local")
def local_network():
    return {"source": "ubuntu_wsl2", "interfaces": local_interfaces(),
            "default_routes": local_routes(),
            "active_probe": False,
            "note": "Read-only local OS interface data. These addresses do not expand scan authorization."}
