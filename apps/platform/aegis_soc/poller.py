from __future__ import annotations
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import httpx

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("aegis-soc-wazuh-poller")


def env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).lower() in {"1", "true", "yes", "on"}


def load_state(path: Path) -> datetime:
    try:
        raw = json.loads(path.read_text())
        value = datetime.fromisoformat(raw["last_timestamp"].replace("Z", "+00:00"))
        return value.astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc) - timedelta(minutes=int(os.getenv("WAZUH_LOOKBACK_MINUTES", "10")))


def save_state(path: Path, value: datetime) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"last_timestamp": value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")}))
    os.replace(tmp, path)


def main():
    indexer = os.getenv("WAZUH_INDEXER_URL", "").rstrip("/")
    username = os.getenv("WAZUH_INDEXER_USERNAME", "")
    password = os.getenv("WAZUH_INDEXER_PASSWORD", "")
    pattern = os.getenv("WAZUH_INDEX_PATTERN", "wazuh-alerts-4.x-*")
    interval = max(5, int(os.getenv("WAZUH_POLL_INTERVAL_SECONDS", "20")))
    batch = min(1000, max(1, int(os.getenv("WAZUH_BATCH_SIZE", "250"))))
    state_path = Path(os.getenv("WAZUH_STATE_PATH", "/app/data/wazuh-poller-state.json"))
    verify_tls = os.getenv("WAZUH_CA_CERT") or env_bool("WAZUH_VERIFY_TLS", True)
    if not indexer or not username or not password:
        raise SystemExit("Set WAZUH_INDEXER_URL, WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD")
    api_base = os.getenv("AEGIS_API_URL", "http://api:8000").rstrip("/")
    api_token = os.getenv("AEGIS_API_TOKEN", "")
    if not api_token:
        raise SystemExit("AEGIS_API_TOKEN is required for the poller")
    auth = (username, password)
    last_seen = load_state(state_path)
    with httpx.Client(timeout=30, verify=verify_tls, auth=auth) as index_client, httpx.Client(timeout=15) as api_client:
        while True:
            try:
                # Re-read an overlap window. Fingerprint-based ingestion makes replay safe.
                start = last_seen - timedelta(minutes=2)
                page = 0
                newest = last_seen
                while page < 20:
                    query = {
                        "size": batch,
                        "from": page * batch,
                        "sort": [{"@timestamp": {"order": "asc"}}],
                        "query": {"range": {"@timestamp": {"gte": start.isoformat().replace("+00:00", "Z")}}},
                    }
                    response = index_client.post(f"{indexer}/{pattern}/_search", json=query)
                    response.raise_for_status()
                    hits = response.json().get("hits", {}).get("hits", [])
                    if not hits:
                        break
                    for hit in hits:
                        source = hit.get("_source", {})
                        ts_raw = source.get("@timestamp") or source.get("timestamp")
                        try:
                            ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00")).astimezone(timezone.utc)
                        except Exception:
                            ts = datetime.now(timezone.utc)
                        ingest = api_client.post(
                            f"{api_base}/api/v1/events/wazuh",
                            json=hit,
                            headers={"Authorization": f"Bearer {api_token}"},
                        )
                        ingest.raise_for_status()
                        if ts > newest:
                            newest = ts
                    if len(hits) < batch:
                        break
                    # Offset pagination is bounded to a modest window; overlaps and dedupe protect replays.
                    page += 1
                if newest > last_seen:
                    last_seen = newest
                    save_state(state_path, last_seen)
                log.info("Poll cycle complete; watermark=%s", last_seen.isoformat())
            except Exception:
                log.exception("Wazuh poll failed; keeping previous watermark")
            time.sleep(interval)


if __name__ == "__main__":
    main()
