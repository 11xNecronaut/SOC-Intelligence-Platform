from datetime import timezone
from aegis_soc.normalizer import normalize_wazuh, parse_timestamp, priority_from_level


def sample():
    return {
        "@timestamp": "2026-12-20T12:30:00Z",
        "agent": {"id": "001", "name": "win-lab", "ip": "192.0.2.5"},
        "rule": {"id": "1001", "level": 10, "description": "Suspicious event", "groups": ["windows", "process_creation"]},
        "data": {"srcip": "192.0.2.99"},
    }


def test_normalizer_preserves_raw_and_extracts_fields():
    raw = sample()
    item = normalize_wazuh(raw)
    assert item["schema_version"] == "1.0"
    assert item["source"] == "wazuh"
    assert item["agent"]["id"] == "001"
    assert item["rule"]["level"] == 10
    assert item["event"]["source_ip"] == "192.0.2.99"
    assert item["raw_event"] == raw
    assert len(item["event_id"]) == 64


def test_fingerprint_is_deterministic():
    raw = sample()
    assert normalize_wazuh(raw)["event_id"] == normalize_wazuh(raw)["event_id"]


def test_timestamp_is_utc():
    value = parse_timestamp("2026-12-20T12:30:00+05:30")
    assert value.tzinfo == timezone.utc
    assert value.hour == 7


def test_priority_mapping():
    assert priority_from_level(13) == "critical"
    assert priority_from_level(9) == "high"
    assert priority_from_level(5) == "medium"
    assert priority_from_level(2) == "low"
