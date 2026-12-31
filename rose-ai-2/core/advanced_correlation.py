"""Deterministic, passive Phase 8 correlation of offline detector findings.

No AI-generated scores, attribution, active probes, or automatic response.
"""
from collections import defaultdict

WEIGHTS = {
    "arp_conflicting_claims": 35,
    "syn_volume": 30,
    "multi_port_contact": 25,
    "dns_request_volume": 15,
    "multiple_dns_responders": 5,
    "traffic_rate_spike": 20,
}
SEVERITY = ((70, "high"), (40, "medium"), (15, "low"), (0, "info"))


def correlate_findings(findings, *, analysis_id=None):
    """Group findings by observed subject, preserving evidence and uncertainty.

    Capture-wide rate spikes stay in their own group: a capture-wide event
    cannot be attributed to a specific host without further evidence.
    """
    groups = defaultdict(list)
    for index, finding in enumerate(findings[:100]):
        if not isinstance(finding, dict):
            continue
        kind = finding.get("kind")
        subject = finding.get("subject")
        if kind not in WEIGHTS or not isinstance(subject, str) or not subject:
            continue
        groups[subject].append((index, finding))

    incidents = []
    for subject, entries in sorted(groups.items()):
        kinds = {finding["kind"] for _, finding in entries}
        # Independent signal types increase priority, not certainty of attack.
        score = min(100, sum(WEIGHTS[kind] for kind in kinds) +
                    (10 if len(kinds) >= 2 else 0))
        severity = next(label for threshold, label in SEVERITY if score >= threshold)
        incidents.append({
            "subject": subject,
            "analysis_id": analysis_id,
            "score": score,
            "severity": severity,
            "confidence": "unverified",
            "signal_types": sorted(kinds),
            "evidence": [
                {"finding_index": index, "kind": finding["kind"],
                 "count": finding.get("count"), "details": finding.get("evidence", {})}
                for index, finding in entries
            ],
            "timeline": [],  # Detector findings lack per-event timestamps.
            "explanation": (
                f"{len(entries)} offline observation(s) across {len(kinds)} "
                "signal type(s). This is a triage priority, not a probability "
                "of compromise or verified attribution."
            ),
            "next_steps": [
                "Review the original authorized capture and time window.",
                "Compare with a known-good baseline and relevant host logs.",
                "Validate alternative benign explanations before escalation.",
            ],
        })
    return {
        "incidents": sorted(incidents, key=lambda item: (-item["score"], item["subject"])),
        "method": "deterministic_offline_signal_correlation_v1",
        "limitations": (
            "No host attribution, learned baseline, event timestamps, attack "
            "confirmation, automatic blocking, or active network operations."
        ),
        "executed": False,
    }
