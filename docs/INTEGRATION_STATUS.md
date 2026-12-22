# Integration and verification status

This file distinguishes code included in the repository from integrations that still require the user's own lab and credentials.

## Included in the package

| Area | Included capability | Verification in this build |
|---|---|---|
| API | FastAPI ingestion, event/case queries, analysis trigger, verdict and audit routes | Exercised with FastAPI TestClient and SQLite |
| Event normalization | UTC timestamp normalization, key field extraction, raw event preservation and SHA-256 fingerprint | Unit tested |
| Idempotency | Duplicate ingestion returns the existing event; cases have unique event IDs | Unit tested for API and worker case creation |
| Durable processing design | PostgreSQL outbox and Redis Streams consumer; database recovery for accepted events missing cases | Recovery and case handling logic unit tested with a fake Redis acknowledgement object; real Redis delivery not exercised here |
| Analyst workspace | Browser UI, API token entry, case queue, raw event view, analysis, verdict and rule catalogue | Static assets included; browser interaction not run in this build environment |
| SOC-LAB | Wazuh manager rules, Windows/Linux agent fragments and benign simulation scripts | XML syntax validated; no real endpoints enrolled |
| Wazuh poller | Read-only Indexer search, timestamp overlap and state file | Code included; no live Indexer queried |
| Ollama | Local `/api/chat` provider adapter | Code included; no live inference request run |
| AegisRAG | Configurable full-URL HTTP bridge | Code included; actual route/payload contract must be verified in the selected upstream checkout |
| Sigma Rule Analyzer | Configurable YAML/NDJSON catalogue and link to included browser | Component source included in `components/sigma-rule-analyzer`; browser startup not verified in this build |
| Docker deployment | Compose file for API/PostgreSQL/Redis/worker/poller and pinned Wazuh network integration | Compose YAML parsed; Docker Compose was not available for container-level validation |

## Checks performed

- `python -m compileall -q apps/platform/aegis_soc`
- `PYTHONPATH=apps/platform pytest -q apps/platform/tests` — **10 passed**
- XML parsing for the manager rules and Linux/Windows agent fragments
- YAML parsing for `compose.yaml`
- JSON parsing for the normalized event schema and sample Wazuh fixture

## Not verified in this build

- A running PostgreSQL + Redis container deployment.
- Wazuh startup, certificate generation, agent enrolment, manager rule loading or real alert delivery.
- Live Wazuh Indexer query permissions and TLS chain.
- Real Redis Stream delivery/reclaim behaviour under failure.
- Ollama model response quality and resource usage.
- AegisRAG route and request/response compatibility.
- The included Sigma Rule Analyzer UI startup.
- Full end-to-end detection → poller → case → AI analysis → analyst feedback.

These are deliberate, explicit verification gaps. Do not describe them as completed deployment tests until they have been performed and recorded.
