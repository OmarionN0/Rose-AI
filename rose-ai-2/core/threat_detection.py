"""Passive offline threat detection. No capture, spoofing, flooding or scanning."""
import ipaddress
import struct
from collections import Counter, defaultdict
from .packet_analysis import frames, decode_packet


def inspect(raw):
    arp_claims = defaultdict(set)
    dns_answers = defaultdict(set)
    dns_requests = Counter()
    syn_targets = defaultdict(set)
    syn_counts = Counter()
    per_second = Counter()
    protocols = Counter()
    first = last = None
    count = 0
    for timestamp, linktype, frame in frames(raw):
        count += 1
        first = timestamp if first is None else min(first, timestamp)
        last = timestamp if last is None else max(last, timestamp)
        per_second[int(timestamp)] += 1
        if linktype == 1 and len(frame) >= 42 and frame[12:14] == b"\x08\x06":
            arp = frame[14:]
            if len(arp) >= 28 and arp[:6] == b"\x00\x01\x08\x00\x06\x04" and arp[6:8] in (b"\x00\x01", b"\x00\x02"):
                mac = ":".join(f"{x:02X}" for x in arp[8:14])
                ip = str(ipaddress.IPv4Address(arp[14:18]))
                if ip != "0.0.0.0":
                    arp_claims[ip].add(mac)
        decoded = decode_packet(linktype, frame)
        if not decoded:
            continue
        protocols[decoded["protocol"]] += 1
        if decoded["syn_only"]:
            syn_counts[decoded["source"]] += 1
            syn_targets[decoded["source"]].add((decoded["destination"], decoded["destination_port"]))
        # DNS header only; do not parse or persist query names or packet payloads.
        if decoded["protocol"] == "udp" and decoded["destination_port"] == 53:
            dns_requests[decoded["source"]] += 1
        # DNS response source address is evidence of a responder, not spoofing proof.
        if decoded["protocol"] == "udp" and decoded["source_port"] == 53:
            dns_answers[decoded["destination"]].add(decoded["source"])
    findings = []
    for address, macs in sorted(arp_claims.items()):
        if len(macs) > 1:
            findings.append({"kind":"arp_conflicting_claims","severity":"medium",
                             "subject":address,"count":len(macs),
                             "evidence":{"claimed_macs":sorted(macs)},
                             "explanation":"Multiple MAC addresses claimed this IP in the capture. DHCP failover, redundancy or spoofing are possible; not verified."})
    for source, count_syn in syn_counts.most_common(20):
        if count_syn >= 100 and count_syn / max(1, (last or 0)-(first or 0)) >= 20:
            findings.append({"kind":"syn_volume","severity":"medium","subject":source,"count":count_syn,
                             "evidence":{"distinct_destination_ports":len(syn_targets[source])},
                             "explanation":"High SYN-only traffic in this capture. No verified DDoS or attack attribution."})
        if len(syn_targets[source]) >= 25:
            findings.append({"kind":"multi_port_contact","severity":"low","subject":source,
                             "count":len(syn_targets[source]),"evidence":{},
                             "explanation":"Many destination/port pairs observed; can reflect normal services or scanning."})
    for source, n in dns_requests.most_common(20):
        if n >= 100:
            findings.append({"kind":"dns_request_volume","severity":"low","subject":source,"count":n,
                             "evidence":{},"explanation":"Many packets to UDP port 53; contents and maliciousness not verified."})
    for destination, responders in dns_answers.items():
        if len(responders) >= 3:
            findings.append({"kind":"multiple_dns_responders","severity":"info","subject":destination,
                             "count":len(responders),"evidence":{"responder_ips":sorted(responders)[:20]},
                             "explanation":"Multiple DNS responder IPs observed. Normal resolver configurations may explain this."})
    peak = max(per_second.values(),default=0)
    if peak >= 1000:
        findings.append({"kind":"traffic_rate_spike","severity":"medium","subject":"capture",
                         "count":peak,"evidence":{"window_seconds":1},
                         "explanation":"High one-second packet count; not proof of a DDoS attack."})
    return {"packet_count":count,"duration_seconds":round(max(0,(last or 0)-(first or 0)),3),
            "protocols":dict(protocols),"peak_packets_per_second":peak,
            "timeline":[{"second":sec,"packets":n} for sec,n in sorted(per_second.items())[:3600]],
            "findings":findings[:100],"active_operations":False,
            "limitations":"Offline, capture-dependent metadata only; no live spoofing, flooding, attribution or blocking."}
