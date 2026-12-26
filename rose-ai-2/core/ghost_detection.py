"""Read-only ghost-device heuristics from existing Windows neighbor observations."""
import ipaddress
from collections import defaultdict
from fastapi import APIRouter, Depends
from .main import authorize
from .soc import database
from .soc_intelligence import initialize

router = APIRouter(prefix="/soc/ghost", tags=["Ghost Detection"], dependencies=[Depends(authorize)])


def assess(rows):
    """Rows: address, mac, hostname, first_seen, last_seen, observations, alias, trusted."""
    by_ip = defaultdict(set)
    by_mac = defaultdict(set)
    devices = []
    for address, mac, hostname, first, last, count, alias, trusted in rows:
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            continue
        mac = str(mac).upper()
        if not mac or mac in ("00-00-00-00-00-00", "00:00:00:00:00:00"):
            continue
        by_ip[address].add(mac)
        by_mac[mac].add(address)
        devices.append({"address": address, "mac": mac, "hostname": hostname,
                        "alias": alias, "trusted": bool(trusted),
                        "first_seen": first, "last_seen": last, "observations": count,
                        "classification": "known" if trusted else "unrecognized"})
    findings = []
    for address, macs in sorted(by_ip.items()):
        if len(macs) > 1:
            findings.append({"kind": "ip_identity_change", "address": address,
                             "identities": sorted(macs), "severity": "low",
                             "explanation": "Multiple MAC identities observed for one IP across history; DHCP reassignment is a possible explanation."})
    for mac, addresses in sorted(by_mac.items()):
        if len(addresses) > 1:
            findings.append({"kind": "mac_multiple_addresses", "mac": mac,
                             "addresses": sorted(addresses), "severity": "info",
                             "explanation": "A MAC has appeared with multiple IPs; this may be normal address reassignment."})
    return {"devices": devices, "findings": findings,
            "unrecognized_count": sum(not d["trusted"] for d in devices),
            "note": "Historical identity changes and unknown devices are observations, not proof of spoofing or compromise."}


@router.get("/assessment")
def ghost_assessment():
    with database() as db:
        initialize(db)
        db.execute("""CREATE TABLE IF NOT EXISTS windows_devices (
            address TEXT NOT NULL, mac TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '',
            first_seen REAL NOT NULL, last_seen REAL NOT NULL, observations INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(address,mac))""")
        rows = db.execute("""SELECT d.address,d.mac,d.hostname,d.first_seen,d.last_seen,
            d.observations,COALESCE(l.alias,''),COALESCE(l.trusted,0)
            FROM windows_devices d LEFT JOIN device_labels l ON UPPER(d.mac)=l.mac
            ORDER BY d.last_seen DESC LIMIT 500""").fetchall()
    return {**assess(rows), "source": "stored_windows_neighbor_observations"}
