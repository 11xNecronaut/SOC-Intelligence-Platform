from __future__ import annotations
import json
import logging
import os
import signal
import time
import uuid
from datetime import datetime, timezone
import redis
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from .config import settings
from .db import Base, SessionLocal, engine
from .models import AuditLog, Investigation, OutboxMessage, SecurityEvent
from .normalizer import priority_from_level
from .analysis_provider import analyze_case

logging.basicConfig(level=settings.log_level)
log = logging.getLogger("aegis-soc-worker")
STREAM = "aegis:security-events"
GROUP = "aegis-investigation-workers"
RUNNING = True


def stop(*_):
    global RUNNING
    RUNNING = False


def make_redis():
    return redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=5, socket_timeout=10)


def dispatch_outbox(client: redis.Redis, batch: int = 50) -> int:
    count = 0
    with SessionLocal() as db:
        rows = db.scalars(select(OutboxMessage).where(OutboxMessage.published_at.is_(None)).order_by(OutboxMessage.id).limit(batch)).all()
        for row in rows:
            payload = json.loads(row.payload)
            client.xadd(STREAM, {"topic": row.topic, "payload": json.dumps(payload)})
            row.published_at = datetime.now(timezone.utc)
            count += 1
        if count:
            db.commit()
    return count


def recover_pending_events(batch: int = 100) -> int:
    """Reconcile durable DB events whose case was not created (for Redis outage/loss)."""
    created = 0
    with SessionLocal() as db:
        events = db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.status == "accepted")
            .order_by(SecurityEvent.id)
            .limit(batch)
        ).all()
        for event in events:
            existing = db.scalar(select(Investigation).where(Investigation.event_id == event.event_id))
            if existing:
                event.status = "case_created"
                continue
            case = Investigation(
                case_id="ASOC-" + uuid.uuid4().hex[:12].upper(),
                event_id=event.event_id,
                status="new",
                priority=priority_from_level(event.rule_level),
                analysis_provider="none",
            )
            db.add(case)
            db.add(AuditLog(case_id=case.case_id, actor_type="system", action="case_created_reconciled", details_json=json.dumps({"event_id": event.event_id, "reason": "durable_event_recovery"})))
            event.status = "case_created"
            created += 1
        if created or events:
            db.commit()
    return created


def process_message(client: redis.Redis, message_id: str, fields: dict[str, str]) -> None:
    body = json.loads(fields.get("payload", "{}"))
    event_id = body.get("event_id")
    if not event_id:
        raise ValueError("Queue message missing event_id")
    with SessionLocal() as db:
        event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
        if not event:
            raise LookupError(f"Event {event_id} is not in the database")
        case = db.scalar(select(Investigation).where(Investigation.event_id == event_id))
        if not case:
            case = Investigation(
                case_id="ASOC-" + uuid.uuid4().hex[:12].upper(),
                event_id=event_id,
                status="new",
                priority=priority_from_level(event.rule_level),
                analysis_provider="none",
            )
            db.add(case)
            event.status = "case_created"
            db.add(AuditLog(case_id=case.case_id, actor_type="system", action="case_created", details_json=json.dumps({"event_id": event_id})))
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                case = db.scalar(select(Investigation).where(Investigation.event_id == event_id))
        # Commit case creation before optional external model calls.
        if case and settings.auto_analyze and not case.analysis_json and (settings.aegisrag_url or settings.ollama_url):
            try:
                provider, result = analyze_case(case, event)
                case.analysis_provider = provider
                case.analysis_json = json.dumps(result, ensure_ascii=False, default=str)
                case.status = "analysis_ready"
                db.add(AuditLog(case_id=case.case_id, actor_type="system", action="analysis_completed", details_json=json.dumps({"provider": provider})))
                db.commit()
            except Exception:
                db.rollback()
                log.exception("Automatic analysis failed for %s; case remains available for manual retry", case.case_id)
    client.xack(STREAM, GROUP, message_id)


def main():
    global RUNNING
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    Base.metadata.create_all(bind=engine)
    client = make_redis()
    while RUNNING:
        try:
            recovered = recover_pending_events()
            if recovered:
                log.warning("Recovered %s event(s) without a case from the durable database", recovered)
            try:
                client.xgroup_create(STREAM, GROUP, id="0-0", mkstream=True)
            except redis.ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    raise
            dispatch_outbox(client)
            messages = client.xreadgroup(GROUP, os.getenv("HOSTNAME", "worker-1"), {STREAM: ">"}, count=20, block=3000)
            for _, entries in messages:
                for message_id, fields in entries:
                    try:
                        process_message(client, message_id, fields)
                    except Exception:
                        log.exception("Message %s failed; it remains pending for recovery", message_id)
            # Recover entries left pending by a previous worker process.
            try:
                claimed = client.xautoclaim(STREAM, GROUP, os.getenv("HOSTNAME", "worker-1"), min_idle_time=60000, start_id="0-0", count=10)
                for message_id, fields in claimed[1]:
                    try:
                        process_message(client, message_id, fields)
                    except Exception:
                        log.exception("Reclaimed message %s failed", message_id)
            except (AttributeError, redis.RedisError):
                pass
        except redis.RedisError:
            log.exception("Redis unavailable; retrying durable outbox dispatch")
            time.sleep(3)
    client.close()


if __name__ == "__main__":
    main()
