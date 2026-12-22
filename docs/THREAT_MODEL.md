# Threat model

## Assets

- Raw endpoint telemetry and investigation history.
- Wazuh Indexer and manager credentials.
- Aegis-SOC API token, PostgreSQL credentials and Redis password.
- AegisRAG knowledge corpus and any connected tools.
- Analyst verdicts and operational decisions.

## Threats and controls

| Threat | Baseline control | Residual risk |
|---|---|---|
| Prompt injection in command line/log text | Telemetry treated as untrusted; fixed system instruction; no arbitrary tool access | LLM may still produce misleading analysis |
| Duplicate event delivery | Deterministic fingerprint, DB uniqueness, idempotent case creation | Fingerprinting entire source document means harmless source-field changes produce distinct IDs |
| Lost event on worker restart | DB transaction + outbox + persistent Redis Streams + acknowledgement after case commit | Requires volume persistence and operational monitoring |
| Unauthorized API ingestion/read | Bearer token checked outside model | Single shared token, no user/role model yet |
| Wazuh credential compromise | Dedicated read-only account recommended | Credentials remain sensitive and must be rotated |
| Indexer exposed to LAN/internet | Shared private Docker network; no host port publication in the lab stack | Wazuh agent ports still need private-network firewalling |
| Hallucinated findings | Evidence discipline and separate AI/analyst fields | Analyst must validate each claim |
| Autonomous harmful action | No response-action tools or endpoint commands | Human analyst can still act outside this platform |
| Tenant data leakage | Tenant field exists in schema but not yet enforced as a multi-user security boundary | Do not use as a production multi-tenant service until authorization/RLS is implemented |
| Malicious/poisoned Sigma or knowledge files | Catalogue parses as data; no automatic execution | Imported files still need review and safe storage |

## Out of scope for this MVP

- Multi-user RBAC and full tenant isolation.
- Production-grade secrets management, key rotation automation and SSO.
- Autonomous response actions.
- Formal compliance certification.
- High-volume ingestion guarantees.
