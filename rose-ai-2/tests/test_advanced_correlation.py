"""Phase 8 deterministic passive correlation regression tests."""
from core.advanced_correlation import correlate_findings


def test_related_signals_group_without_confirming_attack():
    findings = [
        {"kind": "syn_volume", "subject": "192.0.2.10", "count": 120,
         "evidence": {"distinct_destination_ports": 30}},
        {"kind": "multi_port_contact", "subject": "192.0.2.10",
         "count": 30, "evidence": {}},
    ]
    result = correlate_findings(findings, analysis_id=4)
    assert len(result["incidents"]) == 1
    incident = result["incidents"][0]
    assert incident["score"] == 65
    assert incident["severity"] == "medium"
    assert incident["confidence"] == "unverified"
    assert incident["analysis_id"] == 4
    assert len(incident["evidence"]) == 2
    assert incident["timeline"] == []
    assert result["executed"] is False


def test_capture_wide_signal_not_attributed_to_host():
    result = correlate_findings([
        {"kind": "traffic_rate_spike", "subject": "capture", "count": 1000},
        {"kind": "syn_volume", "subject": "192.0.2.2", "count": 150},
    ])
    assert {item["subject"] for item in result["incidents"]} == {
        "capture", "192.0.2.2"
    }


def test_repeated_signal_does_not_inflate_score():
    finding = {"kind": "dns_request_volume", "subject": "192.0.2.1"}
    result = correlate_findings([finding] * 5)
    assert result["incidents"][0]["score"] == 15


def test_unknown_and_malformed_signals_are_ignored():
    result = correlate_findings([
        {"kind": "made_up", "subject": "192.0.2.1"},
        {"kind": "syn_volume", "subject": ""},
        "not a finding",
    ])
    assert result["incidents"] == []
