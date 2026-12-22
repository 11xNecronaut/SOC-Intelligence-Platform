from __future__ import annotations
import hmac
import json
import logging
import secrets
from pathlib import Path
from typing import Any
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload
from .config import settings
from .db import Base, engine, get_db
from .models import AuditLog, Investigation, OutboxMessage, SecurityEvent, utcnow
from .normalizer import normalize_wazuh, parse_timestamp, priority_from_level
from .analysis_provider import analyze_case

logging.basicConfig(level=settings.log_level)
log = logging.getLogger("aegis-soc")
Base.metadata.create_all(bind=engine)
app = FastAPI(title="Aegis-SOC API", version="0.1.0", description="Local-first SOC integration and investigation API")
STATIC = Path(__file__).parent / "static"


def require_auth(authorization: str | None = Header(default=None)) -> None:
    expected = settings.api_token
    if not expected or "CHANGE_ME" in expected:
        raise HTTPException(status_code=503, detail="Set a non-placeholder AEGIS_API_TOKEN in the environment")
    supplied = authorization.removeprefix("Bearer ") if authorization else ""
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Valid Bearer API token required")


class FeedbackIn(BaseModel):
    verdict: str = Field(pattern="^(true_positive|false_positive|benign|needs_review)$")
    notes: str = Field(default="", max_length=4000)


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "aegis-soc-api", "version": "0.1.0"}


@app.get("/")
def workspace():
    return FileResponse(STATIC / "index.html")


@app.get("/static/{filename}")
def static_file(filename: str):
    allowed = {"app.js", "style.css"}
    if filename not in allowed:
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(STATIC / filename)


@app.get("/demo-event.json")
def demo_event():
    return FileResponse(STATIC / "demo-event.json", media_type="application/json")


@app.post("/api/v1/events/wazuh", dependencies=[Depends(require_auth)], status_code=202)
def ingest_wazuh(raw: dict[str, Any], db: Session = Depends(get_db)):
    normalized = normalize_wazuh(raw)
    existing = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == normalized["event_id"]))
    if existing:
        return {"accepted": True, "duplicate": True, "event_id": existing.event_id, "status": existing.status}
    event = SecurityEvent(
        event_id=normalized["event_id"],
        source="wazuh",
        event_timestamp=parse_timestamp(normalized["event_timestamp"]),
        tenant_id=normalized["tenant_id"],
        agent_id=normalized["agent"]["id"],
        agent_name=normalized["agent"]["name"],
        agent_ip=normalized["agent"]["ip"],
        rule_id=normalized["rule"]["id"],
        rule_level=normalized["rule"]["level"],
        rule_description=normalized["rule"]["description"],
        category=normalized["event"]["category"],
        normalized_json=json.dumps(normalized, separators=(",", ":"), ensure_ascii=False),
        raw_json=json.dumps(raw, separators=(",", ":"), ensure_ascii=False, default=str),
        status="accepted",
    )
    db.add(event)
    db.flush()
    db.add(OutboxMessage(topic="security_event.created", payload=json.dumps({"event_id": event.event_id})))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == normalized["event_id"]))
        return {"accepted": True, "duplicate": True, "event_id": existing.event_id if existing else normalized["event_id"]}
    return {"accepted": True, "duplicate": False, "event_id": event.event_id, "status": "queued_for_case_creation"}


@app.get("/api/v1/events", dependencies=[Depends(require_auth)])
def list_events(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    rows = db.scalars(select(SecurityEvent).order_by(desc(SecurityEvent.event_timestamp)).limit(limit)).all()
    return [{"event_id": x.event_id, "event_timestamp": x.event_timestamp.isoformat(), "agent_id": x.agent_id, "agent_name": x.agent_name, "rule_id": x.rule_id, "rule_level": x.rule_level, "rule_description": x.rule_description, "category": x.category, "status": x.status} for x in rows]


def _case_dict(case: Investigation) -> dict[str, Any]:
    event = case.event
    return {
        "case_id": case.case_id,
        "event_id": case.event_id,
        "status": case.status,
        "priority": case.priority,
        "analysis_provider": case.analysis_provider,
        "analysis": json.loads(case.analysis_json) if case.analysis_json else None,
        "analyst_verdict": case.analyst_verdict,
        "analyst_notes": case.analyst_notes,
        "created_at": case.created_at.isoformat(),
        "updated_at": case.updated_at.isoformat(),
        "event": {
            "event_timestamp": event.event_timestamp.isoformat(),
            "agent_id": event.agent_id,
            "agent_name": event.agent_name,
            "agent_ip": event.agent_ip,
            "rule_id": event.rule_id,
            "rule_level": event.rule_level,
            "rule_description": event.rule_description,
            "category": event.category,
            "normalized": json.loads(event.normalized_json),
            "raw": json.loads(event.raw_json),
        },
    }


@app.get("/api/v1/investigations", dependencies=[Depends(require_auth)])
def list_investigations(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)):
    rows = db.scalars(select(Investigation).options(joinedload(Investigation.event)).order_by(desc(Investigation.created_at)).limit(limit)).unique().all()
    return [_case_dict(x) for x in rows]


@app.get("/api/v1/investigations/{case_id}", dependencies=[Depends(require_auth)])
def get_investigation(case_id: str, db: Session = Depends(get_db)):
    case = db.scalar(select(Investigation).options(joinedload(Investigation.event)).where(Investigation.case_id == case_id))
    if not case:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return _case_dict(case)


@app.post("/api/v1/investigations/{case_id}/analyze", dependencies=[Depends(require_auth)])
def analyze_investigation(case_id: str, db: Session = Depends(get_db)):
    case = db.scalar(select(Investigation).options(joinedload(Investigation.event)).where(Investigation.case_id == case_id))
    if not case:
        raise HTTPException(status_code=404, detail="Investigation not found")
    try:
        provider, result = analyze_case(case, case.event)
    except Exception as exc:
        log.exception("Analysis failed for %s", case_id)
        raise HTTPException(status_code=502, detail=f"Analysis provider failed: {type(exc).__name__}") from exc
    case.analysis_provider = provider
    case.analysis_json = json.dumps(result, ensure_ascii=False, default=str)
    case.status = "analysis_ready"
    case.updated_at = utcnow()
    db.add(AuditLog(case_id=case.case_id, actor_type="system", action="analysis_completed", details_json=json.dumps({"provider": provider})))
    db.commit()
    return _case_dict(case)


@app.post("/api/v1/investigations/{case_id}/feedback", dependencies=[Depends(require_auth)])
def investigation_feedback(case_id: str, feedback: FeedbackIn, db: Session = Depends(get_db)):
    case = db.scalar(select(Investigation).where(Investigation.case_id == case_id))
    if not case:
        raise HTTPException(status_code=404, detail="Investigation not found")
    previous_verdict = case.analyst_verdict
    case.analyst_verdict = feedback.verdict
    case.analyst_notes = feedback.notes
    case.status = "reviewed"
    case.updated_at = utcnow()
    db.add(AuditLog(case_id=case.case_id, actor_type="analyst", action="verdict_recorded", details_json=json.dumps({"previous_verdict": previous_verdict, "verdict": feedback.verdict, "notes": feedback.notes})))
    db.commit()
    return {"case_id": case.case_id, "status": case.status, "analyst_verdict": case.analyst_verdict}


@app.get("/api/v1/investigations/{case_id}/audit", dependencies=[Depends(require_auth)])
def investigation_audit(case_id: str, db: Session = Depends(get_db)):
    exists = db.scalar(select(Investigation.id).where(Investigation.case_id == case_id))
    if not exists:
        raise HTTPException(status_code=404, detail="Investigation not found")
    rows = db.scalars(select(AuditLog).where(AuditLog.case_id == case_id).order_by(AuditLog.created_at)).all()
    return [{"actor_type": row.actor_type, "action": row.action, "details": json.loads(row.details_json), "created_at": row.created_at.isoformat()} for row in rows]


@app.get("/api/v1/detections", dependencies=[Depends(require_auth)])
def detection_catalog(q: str = "", limit: int = Query(default=100, ge=1, le=500)):
    roots = []
    if settings.sigma_rules_dir:
        roots.append(Path(settings.sigma_rules_dir))
    roots.append(Path("/workspace/lab-rules/sigma"))
    items: list[dict[str, Any]] = []
    for root in roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".yml", ".yaml", ".ndjson", ".json"}:
                continue
            try:
                if path.suffix.lower() in {".ndjson", ".json"}:
                    text = path.read_text(encoding="utf-8", errors="replace")
                    for line in text.splitlines():
                        if not line.strip():
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        item = {"title": obj.get("name") or obj.get("title") or path.stem, "description": obj.get("description", ""), "id": obj.get("id", ""), "source": str(path)}
                        haystack = json.dumps(item).lower()
                        if not q or q.lower() in haystack:
                            items.append(item)
                else:
                    import yaml
                    obj = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                    if not isinstance(obj, dict):
                        continue
                    item = {"title": obj.get("title", path.stem), "description": obj.get("description", ""), "id": obj.get("id", ""), "level": obj.get("level", ""), "tags": obj.get("tags", []), "source": str(path)}
                    if not q or q.lower() in json.dumps(item).lower():
                        items.append(item)
            except (OSError, ValueError, TypeError):
                continue
            if len(items) >= limit:
                return items[:limit]
    # Stable de-duplication across overlapping roots.
    dedup = {}
    for item in items:
        dedup[(item.get("id"), item.get("title"), item.get("source"))] = item
    return list(dedup.values())[:limit]
