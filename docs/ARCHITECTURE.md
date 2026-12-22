# Architecture

## Design principles

1. Wazuh remains the detection and endpoint-monitoring authority.
2. Aegis-SOC persists raw events before asynchronous processing.
3. Event delivery is at-least-once; case creation is idempotent.
4. Model output is advice, not evidence or authorization.
5. No AI tool receives arbitrary shell, PowerShell, remote-execution or response-action capability.
6. Upstream AegisRAG and Sigma Analyzer remain independent projects.

## Runtime components

| Component | Process | Responsibility |
|---|---|---|
| API | `aegis_soc.main:app` | Authenticated ingestion, case queries, feedback, analysis request and web workspace |
| PostgreSQL | `postgres` | Durable event, investigation and outbox records |
| Redis Streams | `redis` | Asynchronous event distribution |
| Worker | `aegis_soc.worker` | Publish outbox messages, consume events, create cases, optionally invoke AI provider |
| Wazuh poller | `aegis_soc.poller` | Read-only query against Wazuh Indexer and send alert documents to the API |
| AegisRAG | upstream project | Optional AI security evaluation / configured provider endpoint |
| Sigma Rule Analyzer | upstream project | Detection rule browser for Elastic-compatible NDJSON |
| SOC-LAB | lab configuration | Windows/Linux event sources and controlled test telemetry |

## Event lifecycle

1. The poller queries the configured Wazuh alert index pattern.
2. The API receives one raw alert document.
3. The normalizer extracts timestamp, agent, rule and selected event fields. The complete original object is preserved.
4. A deterministic SHA-256 fingerprint is computed over the canonical JSON serialization of the received object.
5. In one database transaction, the API inserts the event and a transactional outbox row.
6. The worker publishes pending outbox rows to Redis Streams. If the process stops after `XADD` but before the outbox update, a duplicate message may be emitted; this is expected.
7. The consumer creates an investigation record with a unique constraint on `event_id` and acknowledges the stream message after the database commit.
8. Optional AI analysis receives a bounded case/event envelope. The model sees telemetry as untrusted evidence, not instructions.
9. The analyst records a verdict independently of AI output.

## Delivery and failure behaviour

- **API crash before transaction commit:** no event is accepted; poller retries on a later overlapping poll.
- **API crash after commit:** event and outbox row remain durable.
- **Worker crash after stream publish:** outbox may publish a duplicate; DB uniqueness prevents duplicate cases.
- **Worker crash before acknowledgement:** Redis retains a pending message; another worker can claim it after the idle threshold.
- **AI provider unavailable:** the case remains persisted and can be analysed manually later.
- **Poller restart:** the state file stores a timestamp watermark, and the poller deliberately re-reads a two-minute overlap. The API deduplicates replayed events.

The poller uses bounded time-window/offset pagination. It is appropriate for a small SOC lab, not a high-volume SIEM pipeline. For high event volume, replace it with a version-tested event delivery mechanism or cursor/PIT implementation and load-test backpressure.

## Integration boundaries

### Wazuh

The poller uses the Wazuh Indexer REST search endpoint with Basic Auth. It only reads alert documents. The Indexer URL, index pattern, credentials and TLS verification are settings. Do not hard-code passwords or assume every Wazuh major version has the same index names.

### AegisRAG

The current AegisRAG upstream README documents a FastAPI API on port 8000 but does not establish a stable SOC investigation contract. Therefore `AEGISRAG_INTEGRATION_URL` must be a full, verified endpoint URL. The adapter sends a JSON envelope with case metadata and event context. Confirm the route and request schema using the running API's OpenAPI docs before enabling it. No guessed path is shipped as a default.

### Sigma Rule Analyzer

The upstream app reads Elastic-compatible NDJSON rules from `SIGMA_RULES_DIR` and exposes a browser UI on port 8082. Aegis-SOC also scans configured YAML/NDJSON files for an at-a-glance catalogue. This is catalogue integration, not runtime execution of Sigma rules. Wazuh rules are configured and evaluated by Wazuh independently.

## Trust boundaries

- Endpoint logs, command lines, usernames, file paths and alert descriptions are untrusted.
- Retrieved documents and AI tool results are untrusted.
- API token authentication is enforced outside model prompts. Tenant-level authorization is not implemented in this MVP; `tenant_id` is a data label, not an access-control boundary.
- Analysis provider responses are stored as untrusted AI output.
- Case feedback is a human-authored record and remains distinct from model analysis.

## Scaling path

For a larger deployment, consider: tenant identity enforcement and row-level security, Alembic migrations, durable message retries/dead-letter queue, structured observability, PIT-based Wazuh pagination, dedicated read-only index roles, API rate limiting, a proper identity provider, evidence object storage, report versioning and integration contract tests against pinned AegisRAG/Wazuh builds.
