import json
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from aegis_soc.db import Base, get_db
from aegis_soc.main import app
from aegis_soc.models import OutboxMessage, SecurityEvent

engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
Base.metadata.create_all(engine)
TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def override_db():
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_db
client = TestClient(app)
HEADERS = {"Authorization": "Bearer dev-only-change-me"}
EVENT = {
    "@timestamp": "2026-12-20T12:30:00Z",
    "agent": {"id": "001", "name": "test-agent", "ip": "192.0.2.10"},
    "rule": {"id": "100101", "level": 10, "description": "Test alert", "groups": ["test"]},
    "data": {},
}


def test_auth_required():
    response = client.get("/api/v1/events")
    assert response.status_code == 401


def test_ingest_is_idempotent_and_writes_outbox():
    first = client.post("/api/v1/events/wazuh", json=EVENT, headers=HEADERS)
    second = client.post("/api/v1/events/wazuh", json=EVENT, headers=HEADERS)
    assert first.status_code == 202
    assert first.json()["duplicate"] is False
    assert second.json()["duplicate"] is True
    with TestingSession() as db:
        assert len(db.scalars(select(SecurityEvent)).all()) == 1
        assert len(db.scalars(select(OutboxMessage)).all()) == 1


def test_normalized_event_is_available_via_api():
    response = client.get("/api/v1/events", headers=HEADERS)
    assert response.status_code == 200
    assert any(x["rule_id"] == "100101" for x in response.json())


def test_feedback_is_recorded_in_audit_log():
    from datetime import datetime, timezone
    from aegis_soc.models import Investigation, SecurityEvent, AuditLog
    from sqlalchemy import select
    event_id = "b" * 64
    with TestingSession() as db:
        event = SecurityEvent(
            event_id=event_id, source="wazuh", event_timestamp=datetime.now(timezone.utc),
            tenant_id="soc-lab", agent_id="002", agent_name="test-endpoint", agent_ip="192.0.2.11",
            rule_id="100101", rule_level=8, rule_description="Test case", category="test",
            normalized_json=json.dumps({"event_id": event_id}), raw_json="{}", status="case_created",
        )
        db.add(event)
        db.flush()
        db.add(Investigation(case_id="ASOC-TESTAUDIT01", event_id=event_id, priority="high", status="new"))
        db.commit()
    response = client.post(
        "/api/v1/investigations/ASOC-TESTAUDIT01/feedback",
        json={"verdict": "false_positive", "notes": "Expected lab activity"},
        headers=HEADERS,
    )
    assert response.status_code == 200
    audit = client.get("/api/v1/investigations/ASOC-TESTAUDIT01/audit", headers=HEADERS)
    assert audit.status_code == 200
    assert audit.json()[0]["action"] == "verdict_recorded"
    assert audit.json()[0]["details"]["verdict"] == "false_positive"
