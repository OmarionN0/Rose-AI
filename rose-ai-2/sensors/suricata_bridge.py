#!/usr/bin/env python3
"""Opt-in local Suricata EVE alert bridge. Reads a chosen JSONL file; no sniffing.

Usage:
  python sensors/suricata_bridge.py --file /var/log/suricata/eve.json --once
  python sensors/suricata_bridge.py --file /var/log/suricata/eve.json --follow
Requires ROSE_AI_TOKEN in environment. Do not run as root; grant read access to
the log via a dedicated group or a restricted log-export copy.
"""
import argparse
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

def normalize(raw):
    if raw.get("event_type") != "alert" or not isinstance(raw.get("alert"), dict):
        return None
    alert = raw["alert"]
    priority = alert.get("severity", 3)
    level = "high" if priority == 1 else "medium" if priority == 2 else "low"
    return {"sensor": "suricata", "signature": str(alert.get("signature", "Unknown alert"))[:400],
            "signature_id": alert.get("signature_id") if isinstance(alert.get("signature_id"), int) and alert["signature_id"] >= 0 else None,
            "source": str(raw.get("src_ip") or ""), "destination": str(raw.get("dest_ip") or ""), "severity": level}

def send(alerts, token, endpoint):
    if not alerts:
        return
    data = json.dumps({"alerts": alerts}).encode()
    req = urllib.request.Request(endpoint, data=data, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=8) as response:
        if response.status != 201:
            raise RuntimeError("Unexpected ingestion response")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True, type=Path, help="Existing authorized Suricata EVE JSONL file")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="Import file once")
    mode.add_argument("--follow", action="store_true", help="Start at end and ingest new events")
    parser.add_argument("--endpoint", default="http://127.0.0.1:8010/soc/sensor/alerts")
    args = parser.parse_args()
    if args.endpoint != "http://127.0.0.1:8010/soc/sensor/alerts":
        parser.error("Only the loopback R.O.S.E. ingestion endpoint is supported")
    token = os.environ.get("ROSE_AI_TOKEN", "")
    if len(token) < 32:
        parser.error("ROSE_AI_TOKEN must be configured (32+ characters)")
    if not args.file.is_file():
        parser.error("Suricata log file does not exist")
    print("R.O.S.E. sensor bridge running; only alert events are forwarded.")
    with args.file.open(encoding="utf-8", errors="replace") as stream:
        if args.follow:
            stream.seek(0, 2)
        while True:
            batch = []
            for _ in range(100):
                line = stream.readline()
                if not line:
                    break
                try:
                    event = normalize(json.loads(line))
                    if event:
                        batch.append(event)
                except (ValueError, TypeError, KeyError):
                    continue
            if batch:
                try:
                    send(batch, token, args.endpoint)
                    print(f"Ingested {len(batch)} alerts")
                except (urllib.error.URLError, RuntimeError) as exc:
                    print(f"Delivery failed; stopping to avoid silently losing alerts: {exc}")
                    raise SystemExit(1)
            if not args.follow:
                if not line:
                    break
                continue
            if not batch:
                time.sleep(2)

if __name__ == "__main__":
    main()
