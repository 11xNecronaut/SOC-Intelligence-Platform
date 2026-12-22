from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def _dig(obj: dict[str, Any], *path: str, default: Any = None) -> Any:
    cur: Any = obj
    for key in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
    return default if cur is None else cur


def parse_timestamp(value: Any) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc)
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def normalize_wazuh(raw: dict[str, Any], tenant_id: str = "soc-lab") -> dict[str, Any]:
    """Normalize a Wazuh Indexer document or Wazuh alert API object.

    Preserve the complete original object. Input telemetry is untrusted data.
    """
    source = raw.get("_source") if isinstance(raw.get("_source"), dict) else raw
    rule = source.get("rule") if isinstance(source.get("rule"), dict) else {}
    agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
    data = source.get("data") if isinstance(source.get("data"), dict) else {}
    groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
    try:
        rule_level = int(rule.get("level", 0) or 0)
    except (TypeError, ValueError):
        rule_level = 0
    rule_level = max(0, min(rule_level, 16))
    category = str(groups[0]) if groups else str(source.get("event", {}).get("category", "unknown") if isinstance(source.get("event"), dict) else "unknown")
    event_timestamp = parse_timestamp(source.get("@timestamp") or source.get("timestamp"))
    stable_raw = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    fingerprint = hashlib.sha256(stable_raw.encode("utf-8")).hexdigest()
    normalized = {
        "schema_version": "1.0",
        "event_id": fingerprint,
        "source": "wazuh",
        "event_timestamp": event_timestamp.isoformat().replace("+00:00", "Z"),
        "ingested_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "tenant_id": tenant_id,
        "agent": {
            "id": str(agent.get("id", "unknown")),
            "name": str(agent.get("name", "unknown")),
            "ip": str(agent.get("ip", "")),
        },
        "rule": {
            "id": str(rule.get("id", "unknown")),
            "level": rule_level,
            "description": str(rule.get("description", "")),
            "groups": [str(x) for x in groups],
        },
        "event": {
            "category": category,
            "source_ip": str(_dig(data, "srcip", default="")),
            "user": str(_dig(data, "srcuser", default="")),
        },
        "raw_event": raw,
    }
    return normalized


def priority_from_level(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"
