"""Deterministic spoofing detection exercises using synthetic observations only."""
import ipaddress
import re
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from .main import authorize

router = APIRouter(prefix="/soc/spoof-lab", tags=["Offline spoofing lab"], dependencies=[Depends(authorize)])
MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


class Claim(BaseModel):
    address: str = Field(min_length=2, max_length=64)
    mac: str = Field(min_length=17, max_length=17)
    sequence: int = Field(ge=0, le=100000)


class Simulation(BaseModel):
    claims: list[Claim] = Field(min_length=1, max_length=200)


@router.post("/simulate")
def simulate(payload: Simulation):
    observations = {}
    for claim in payload.claims:
        try:
            address = ipaddress.ip_address(claim.address)
        except ValueError:
            raise HTTPException(422, "Invalid IP in synthetic claim")
        if not MAC.fullmatch(claim.mac):
            raise HTTPException(422, "Invalid MAC in synthetic claim")
        if address.version != 4 or not address.is_private:
            raise HTTPException(422, "Synthetic ARP claims must use private IPv4 addresses")
        observations.setdefault(str(address), []).append((claim.sequence, claim.mac.lower()))
    findings = []
    for address, values in observations.items():
        macs = sorted({mac for _, mac in values})
        if len(macs) > 1:
            findings.append({"kind": "arp_conflicting_claims", "address": address,
                             "mac_candidates": macs, "severity": "medium",
                             "explanation": "Multiple MAC claims for one private IPv4 address in synthetic data; not proof of an attack."})
    return {"executed": False, "network_packets_sent": 0, "mode": "synthetic",
            "claims_processed": len(payload.claims), "findings": findings,
            "note": "This exercise performs no spoofing or live network operations."}
