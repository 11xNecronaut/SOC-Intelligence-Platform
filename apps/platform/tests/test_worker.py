import importlib
import json
import sys
import types
from datetime import datetime, timezone

from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Redis is not needed for this unit test; only the message-processing function is exercised.
if importlib.util.find_spec("redis") is None:
    fake = types.ModuleType("redis")
    class RedisError(Exception): pass
    class ResponseError(RedisError): pass
    fake.RedisError = RedisError
    fake.ResponseError = ResponseError
    sys.modules["redis"] = fake

from aegis_soc.db import Base
from aegis_soc.models import AuditLog, Investigation, SecurityEvent
from aegis_soc import worker

engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
Base.metadata.create_all(engine)
TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
worker.SessionLocal = TestingSession


class FakeRedis:
    def __init__(self): self.acks = []
    def xack(self, stream, group, message_id): self.acks.append((stream, group, message_id))


def test_worker_creates_one_case_and_acknowledges_after_commit():
    event_id = "a" * 64
    with TestingSession() as db:
        db.add(SecurityEvent(
            event_id=event_id, source="wazuh", event_timestamp=datetime.now(timezone.utc),
            tenant_id="soc-lab", agent_id="001", agent_name="linux-lab", agent_ip="192.0.2.3",
            rule_id="100200", rule_level=7, rule_description="Synthetic SSH failure", category="ssh",
            normalized_json=json.dumps({"event_id": event_id}), raw_json="{}", status="accepted",
        ))
        db.commit()

    client = FakeRedis()
    message = {"payload": json.dumps({"event_id": event_id})}
    worker.process_message(client, "1-0", message)
    worker.process_message(client, "2-0", message)

    with TestingSession() as db:
        assert db.scalar(select(func.count(Investigation.id))) == 1
        assert db.scalar(select(func.count(AuditLog.id))) == 1
        case = db.scalar(select(Investigation))
        assert case.priority == "medium"
        assert case.status == "new"
    assert len(client.acks) == 2


def test_database_reconciler_creates_case_without_redis():
    event_id = "c" * 64
    with TestingSession() as db:
        db.add(SecurityEvent(
            event_id=event_id, source="wazuh", event_timestamp=datetime.now(timezone.utc),
            tenant_id="soc-lab", agent_id="003", agent_name="recovery-agent", agent_ip="192.0.2.4",
            rule_id="100101", rule_level=12, rule_description="Recovered event", category="test",
            normalized_json=json.dumps({"event_id": event_id}), raw_json="{}", status="accepted",
        ))
        db.commit()
    assert worker.recover_pending_events(batch=10) == 1
    with TestingSession() as db:
        case = db.scalar(select(Investigation).where(Investigation.event_id == event_id))
        assert case is not None
        assert case.priority == "critical"
        event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
        assert event.status == "case_created"
