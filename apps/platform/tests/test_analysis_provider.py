import json
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from aegis_soc import analysis_provider
from aegis_soc.models import Investigation, SecurityEvent


def make_case_and_event():
    event = SecurityEvent(
        event_id="a" * 64,
        source="wazuh",
        event_timestamp=datetime.now(timezone.utc),
        tenant_id="soc-lab",
        agent_id="001",
        agent_name="windows-lab",
        agent_ip="192.0.2.10",
        rule_id="100101",
        rule_level=10,
        rule_description="Synthetic PowerShell alert",
        category="process_creation",
        normalized_json=json.dumps({
            "event_id": "a" * 64,
            "process": "powershell.exe",
            "command_line": "powershell.exe -NoProfile",
        }),
        raw_json='{"secret_marker":"RAW_TELEMETRY_MUST_NOT_LEAK"}',
    )

    case = Investigation(
        case_id="ASOC-TEST0001",
        event_id=event.event_id,
        status="new",
        priority="high",
    )
    return case, event


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self.body


class FakeClient:
    def __init__(self, response, captured):
        self.response = response
        self.captured = captured

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def post(self, url, **kwargs):
        self.captured["url"] = url
        self.captured["kwargs"] = kwargs
        return self.response


def configure_settings(monkeypatch, **changes):
    configured = replace(analysis_provider.settings, **changes)
    monkeypatch.setattr(analysis_provider, "settings", configured)


def test_payload_excludes_raw_telemetry_and_bounds_fields():
    case, event = make_case_and_event()

    payload = analysis_provider.build_case_payload(case, event)
    serialized = json.dumps(payload)

    assert "RAW_TELEMETRY_MUST_NOT_LEAK" not in serialized
    assert payload["event"]["event_id"] == event.event_id
    assert payload["event"]["rule_id"] == "100101"
    assert payload["event"]["agent_name"] == "windows-lab"
    assert len(payload["event"]["normalized_event"]) <= 6000


def test_aegisrag_request_uses_bearer_auth_and_returns_context(monkeypatch):
    case, event = make_case_and_event()
    captured = {}

    response_body = {
        "answer": "Relevant guidance: review process creation telemetry.",
        "sources": [{"title": "SOC Investigation Guide"}],
        "tool_trace": [],
        "security": {"controls": ["tool_policy"], "redactions": 0},
        "request_id": "request-test-001",
    }

    configure_settings(
        monkeypatch,
        aegisrag_url="http://127.0.0.1:8000/ask",
        aegisrag_token="test-service-token",
        aegisrag_timeout=15,
    )

    monkeypatch.setattr(
        analysis_provider.httpx,
        "Client",
        lambda timeout: FakeClient(FakeResponse(response_body), captured),
    )

    provider, result = analysis_provider.analyze_case(case, event)

    assert provider == "aegisrag"
    assert result["summary"] == response_body["answer"]
    assert result["hypotheses"] == []
    assert result["mitre_attack"] == []
    assert result["aegisrag_context"]["request_id"] == "request-test-001"

    assert captured["url"] == "http://127.0.0.1:8000/ask"
    assert captured["kwargs"]["headers"]["Authorization"] == (
        "Bearer test-service-token"
    )
    assert len(captured["kwargs"]["json"]["question"]) <= 2900
    assert "RAW_TELEMETRY_MUST_NOT_LEAK" not in (
        captured["kwargs"]["json"]["question"]
    )


def test_aegisrag_missing_token_fails_closed(monkeypatch):
    case, event = make_case_and_event()

    configure_settings(
        monkeypatch,
        aegisrag_url="http://127.0.0.1:8000/ask",
        aegisrag_token="",
    )

    with pytest.raises(RuntimeError, match="AEGISRAG_API_TOKEN"):
        analysis_provider.analyze_case(case, event)


@pytest.mark.parametrize("body", [
    [],
    {"sources": [], "tool_trace": []},
    {"answer": None},
    {"answer": 123},
])
def test_aegisrag_invalid_response_fails_closed(monkeypatch, body):
    case, event = make_case_and_event()
    captured = {}

    configure_settings(
        monkeypatch,
        aegisrag_url="http://127.0.0.1:8000/ask",
        aegisrag_token="test-service-token",
    )

    monkeypatch.setattr(
        analysis_provider.httpx,
        "Client",
        lambda timeout: FakeClient(FakeResponse(body), captured),
    )

    with pytest.raises(RuntimeError):
        analysis_provider.analyze_case(case, event)
