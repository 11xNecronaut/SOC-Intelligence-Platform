# API reference

Base URL: `http://localhost:8090`

Except for `/healthz`, `/` and static assets, all routes require:

```http
Authorization: Bearer <AEGIS_API_TOKEN>
```

## `POST /api/v1/events/wazuh`

Accepts a Wazuh Indexer hit object (with `_source`) or a Wazuh alert object. Returns HTTP 202 and the normalized event fingerprint. Replays return `duplicate: true`.

Example:

```bash
curl -sS -X POST http://localhost:8090/api/v1/events/wazuh \
  -H "Authorization: Bearer $AEGIS_API_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @examples/wazuh-alert.json
```

## `GET /api/v1/events?limit=50`

Returns latest accepted events. Limit range: 1–200.

## `GET /api/v1/investigations?limit=50`

Returns latest investigations with event context and any saved AI analysis. Limit range: 1–200.

## `GET /api/v1/investigations/{case_id}`

Returns one case, normalized source event and raw source event.

## `POST /api/v1/investigations/{case_id}/analyze`

Invokes the configured AegisRAG endpoint or Ollama. If neither is configured, returns HTTP 502. Provider output is persisted as advisory analysis.

## `POST /api/v1/investigations/{case_id}/feedback`

Request body:

```json
{"verdict":"false_positive","notes":"Expected admin maintenance activity; corroborated with change record."}
```

Allowed verdicts are `true_positive`, `false_positive`, `benign` and `needs_review`.

## `GET /api/v1/detections?q=keyword&limit=100`

Scans configured YAML/NDJSON/JSON rule sources and returns a basic catalogue. It does not compile Sigma rules or execute them against endpoint events.

## `GET /healthz`

Unauthenticated liveness endpoint. It does not perform a full dependency/readiness check.

## `GET /api/v1/investigations/{case_id}/audit`

Returns case creation, analysis completion and analyst verdict audit records.
