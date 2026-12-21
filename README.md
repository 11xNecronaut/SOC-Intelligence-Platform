# Aegis-SOC

**Aegis Security Operations Platform** is a local-first SOC engineering ecosystem that connects endpoint telemetry, detection engineering, and AI-assisted investigation.

> **Wazuh detects. Sigma explains detection logic. AegisRAG investigates. The analyst decides.**

Aegis-SOC combines its integration core and SOC lab with included source copies of three component projects:

| Component | Role | Source |
|---|---|---|
| **SOC-LAB** | Windows/Linux endpoint telemetry, Wazuh manager/indexer/dashboard, lab detections and repeatable simulations | Lab configuration and included Wazuh Docker source |
| **AegisRAG** | Security evaluation of multi-tenant RAG systems and tool-using agents; optional investigation intelligence provider | Included source in `components/aegisrag` |
| **Sigma Rule Analyzer** | Search and inspect Elastic-compatible NDJSON detections and MITRE ATT&CK mappings | Included source in `components/sigma-rule-analyzer` |
| **Aegis-SOC Core** | Wazuh event ingestion, normalization, durable queue, investigation records, local model integration and analyst workspace | This repository |

The component source trees are included as ordinary directories in this repository. Their original project origins and separate licenses are documented in `README_COMPONENTS.md` and `THIRD_PARTY_NOTICES.md`. This repository does not require Git submodule initialization or write access to the upstream projects.

## What is implemented here

- FastAPI service with authenticated Wazuh event ingestion and analyst APIs.
- Canonical event normalization and deterministic SHA-256 event fingerprints.
- PostgreSQL-backed event, investigation and transactional outbox records.
- Redis Streams dispatcher/consumer with idempotent case creation.
- Wazuh Indexer poller with overlapping time windows and API-side deduplication.
- Optional local Ollama analysis and a configurable AegisRAG HTTP bridge.
- Basic analyst workspace for event queue, cases, AI analysis and analyst verdicts.
- A Wazuh-oriented Windows/Linux lab layout, custom manager rules and simulation scripts.
- Unit tests and GitHub Actions CI for the integration core.

## Important project status

This repository is a **runnable integration MVP and lab foundation**, not a certified production SIEM or a claim that the whole stack has already been deployed on your computer. The included component directories contain source copies of their respective projects, with their licenses preserved. AegisRAG's current documented role is an experimental AI security evaluation lab, and Sigma Rule Analyzer's current documented role is a local NDJSON rule browser. Aegis-SOC uses host port 8090 so it can run beside AegisRAG on port 8000. Aegis-SOC does not invent undocumented routes inside either project. The AegisRAG bridge therefore accepts an explicit full endpoint URL after you verify the endpoint in the running AegisRAG API docs.

The end-to-end integration is testable with the included synthetic Wazuh event. Live Wazuh polling additionally requires the Wazuh stack, credentials, and a locally reachable Indexer API. Live AegisRAG invocation requires a configured, verified endpoint. Do not describe those live integrations as tested until you have run them in your environment.

## Architecture

```mermaid
flowchart TD
  W[Windows endpoint<br/>Sysmon + Event Logs] --> M[Wazuh agent / manager]
  L[Linux endpoint<br/>auth + audit + syslog] --> M
  M --> I[Wazuh Indexer]
  I --> P[Wazuh poller]
  P --> API[ Aegis-SOC API ]
  API --> DB[(PostgreSQL<br/>events + cases + outbox)]
  DB --> D[Outbox dispatcher]
  D --> R[(Redis Streams)]
  R --> WK[Investigation worker]
  WK --> AR[AegisRAG bridge<br/>optional, configured endpoint]
  WK --> O[Ollama<br/>local inference fallback]
  S[Sigma Rule Analyzer<br/>NDJSON rule corpus] --> H[Analyst workspace]
  WK --> H
  API --> H
  A[Human analyst] --> H
  H --> A
```

### Core responsibilities

- **Wazuh:** collect and detect endpoint activity. Aegis-SOC does not replace its rules engine.
- **Sigma Rule Analyzer:** inspect detection content, metadata, queries and ATT&CK mappings. A rule catalogue entry is not proof that Wazuh executed that rule.
- **AegisRAG:** evaluate and harden RAG/tool-agent security; optionally provide a configured investigation endpoint. Aegis-SOC never assumes an API route that the upstream project has not documented.
- **Aegis-SOC:** normalize and persist events, create cases, call configured analysis providers, retain provenance and record analyst decisions.

## Requirements

- Linux host recommended for the lab (Ubuntu 22.04+); Windows/macOS can run the platform core with Docker Desktop, but endpoint setup differs.
- Docker Engine and Docker Compose plugin.
- Git.
- Python 3.11+ for local development/tests.
- For the full Wazuh single-node stack, follow the official Wazuh hardware/storage guidance. Current Wazuh Docker documentation lists at least 4 CPU cores, 8 GB RAM and 50 GB disk for a single-node stack; multi-node is heavier. On a 16 GB laptop, run the SOC stack selectively and avoid starting every optional service simultaneously.
- For AI analysis, Ollama installed on the host with a local model pulled, for example `ollama pull qwen3:8b`.

Official Wazuh deployment guide: [Wazuh Docker deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).

## Quick start: integration core (demo mode)

This starts the Aegis-SOC API, PostgreSQL, Redis and worker. It does **not** start Wazuh or assume an existing SOC-LAB. The Compose file derives the database and Redis URLs from the credentials in `.env`, so use URL-safe alphanumeric passwords for those services.

```bash
cp .env.example .env
# Edit .env and set strong POSTGRES_PASSWORD, REDIS_PASSWORD and AEGIS_API_TOKEN values.
docker compose up --build -d
```

Open `http://localhost:8090`. Enter the `AEGIS_API_TOKEN` from `.env` in the workspace, then choose **Load demo event**. The API persists the synthetic event, the outbox dispatcher publishes it to Redis Streams, and the worker creates an investigation case. The demo event is synthetic and does not represent a real endpoint compromise.

Useful endpoints:

- `GET /healthz` (no authentication)
- `POST /api/v1/events/wazuh`
- `GET /api/v1/events`
- `GET /api/v1/investigations`
- `GET /api/v1/investigations/{id}`
- `GET /api/v1/investigations/{id}/audit`
- `POST /api/v1/investigations/{id}/analyze`
- `POST /api/v1/investigations/{id}/feedback`
- `GET /api/v1/detections`
- OpenAPI docs: `http://localhost:8090/docs`

All `/api/v1/*` endpoints require `Authorization: Bearer <AEGIS_API_TOKEN>`.

## Included component source

The following component source trees are already included as ordinary directories:

- `components/aegisrag` — AegisRAG source, originating from [11xNecronaut/Aegis-Rag](https://github.com/11xNecronaut/Aegis-Rag).
- `components/sigma-rule-analyzer` — Sigma Rule Analyzer source, originating from [11xNecronaut/sigma-rule-analyzer](https://github.com/11xNecronaut/sigma-rule-analyzer).
- `lab/soc-lab/wazuh-docker` — Wazuh Docker source, originating from [wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker).

These are included source copies, not Git submodules. You can publish this repository independently. Preserve the component license and copyright notices when modifying or redistributing their source.
## Start the SOC-LAB

The SOC-LAB is created in `lab/soc-lab/`. It contains endpoint configuration fragments, Wazuh local rules, lab scenarios, safe simulation scripts and the included Wazuh Docker source. Read `lab/soc-lab/README.md` and the documentation included with the Wazuh source before deployment.

1. Set the Linux kernel map limit required by the Indexer:

   ```bash
   sudo sysctl -w vm.max_map_count=262144
   ```

2. Follow the included Wazuh `single-node` certificate/password generation instructions. Do not reuse example credentials.
3. Use `scripts/wazuh-up.sh` after completing certificate setup. The supplied Compose override removes the Indexer host port entirely, binds the dashboard and manager API to loopback, and creates the `wazuh_default` network used by the poller. Agent ports remain published for the trusted lab subnet; restrict them with your host firewall.
4. Install and enrol the Windows/Linux Wazuh agents. Merge the corresponding configuration fragment from `lab/soc-lab/agents/` into each agent's `ossec.conf`, then restart the agent.
5. Copy/merge `lab/soc-lab/manager/local_rules.xml` into the manager rules directory and restart the manager after validating the XML.

The lab rules are starter detections. Validate them against your installed Wazuh release and the actual event field names before treating them as coverage.

## Connect Wazuh to Aegis-SOC

Set these values in `.env`:

```dotenv
WAZUH_INDEXER_URL=https://wazuh.indexer:9200
WAZUH_INDEXER_USERNAME=admin
WAZUH_INDEXER_PASSWORD=replace-with-your-indexer-password
WAZUH_INDEX_PATTERN=wazuh-alerts-4.x-*
WAZUH_VERIFY_TLS=false
WAZUH_POLL_INTERVAL_SECONDS=20
```

`WAZUH_VERIFY_TLS=false` is only for a disposable local lab using the upstream self-signed certificate. For certificate verification, copy the appropriate CA certificate to `lab/soc-lab/certs/root-ca.pem` and set `WAZUH_CA_CERT=/run/wazuh-certs/root-ca.pem`; the poller container mounts that directory read-only. Do not expose port 9200 to the public internet. The poller reads alerts only; it does not call Wazuh response endpoints. The `read_only_alert_user` in `.env.example` is a placeholder account name: create an Indexer user/role with read-only access to the alert indices before using it.

Start the poller profile after the Indexer is healthy:

```bash
docker compose --profile wazuh up --build -d wazuh-poller
```

The poller joins the `wazuh_default` Docker network and connects to the Indexer by its internal service DNS name. Do not publish Indexer port 9200 to the host or LAN for this setup.

## Connect AegisRAG

The included AegisRAG source has its own README. Its documented quick start is:

```bash
cd components/aegisrag
make install
make seed
make run
```

The upstream README documents its local API at `http://127.0.0.1:8000` and the API docs should be inspected before selecting an investigation route. Aegis-SOC intentionally does not guess that route.

After confirming the correct AegisRAG endpoint and payload contract, configure:

```dotenv
AEGISRAG_INTEGRATION_URL=http://host.docker.internal:8000/<verified-investigation-endpoint>
AEGISRAG_API_TOKEN=
```

The bridge sends a bounded JSON envelope containing the investigation metadata and normalized event. Its response is stored as **AI-generated analysis**, not as verified evidence. If the bridge URL is empty, the worker can use Ollama directly when `OLLAMA_URL` is configured.

## Run Sigma Rule Analyzer

```bash
cd components/sigma-rule-analyzer
unzip -o rules/ndjson.zip -d rules/
export SIGMA_RULES_DIR="$PWD/rules/ndjson"
cd app
python3 app.py
```

Open `http://127.0.0.1:8082`. Aegis-SOC includes its own small detection catalogue endpoint for the local YAML/NDJSON paths configured with `SIGMA_RULES_DIR`; the upstream browser remains independently runnable.

## Run tests locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r apps/platform/requirements.txt -r apps/platform/requirements-dev.txt
PYTHONPATH=apps/platform pytest -q apps/platform/tests
```

## Security model

- API token required for event and case APIs; rotate the example token before use.
- Raw Wazuh events are stored separately from normalized fields and treated as untrusted input.
- Deterministic normalization and fingerprinting happen before AI analysis.
- Redis delivery is backed by a PostgreSQL transactional outbox; case creation is idempotent.
- Model output is advisory. It cannot run shell commands, modify Wazuh, isolate endpoints or close an incident automatically.
- Analyst verdicts are recorded separately from model output.
- Wazuh Indexer credentials are read-only in principle; configure an Indexer account with only the required alert-search permission instead of reusing `admin` for ongoing use.
- Bind development ports to localhost or protect them with a firewall. Do not expose the API, Redis, PostgreSQL or Indexer to the internet.
- Do not commit `.env`, private certificates, API tokens, agent keys, raw production logs or customer data.

See [SECURITY.md](SECURITY.md), [architecture](docs/ARCHITECTURE.md), [data model](docs/DATA_MODEL.md), [deployment guide](docs/DEPLOYMENT.md), [integration status](docs/INTEGRATION_STATUS.md) and [GitHub publishing guide](docs/PUBLISH_TO_GITHUB.md).

## Repository layout

```text
Aegis-SOC/
├── apps/platform/
│   ├── aegis_soc/               # FastAPI, worker, poller and analyst workspace
│   └── tests/                   # Unit and API tests
├── lab/soc-lab/                 # New SOC lab configs, rules and scenarios
│   └── wazuh-docker/            # Included Wazuh Docker source
├── components/                  # Included AegisRAG and Sigma Rule Analyzer source
├── docs/                        # Architecture, deployment, workflow and security
├── examples/                    # Synthetic Wazuh alert fixture
├── schemas/                     # Canonical event JSON Schema
├── scripts/                     # Bootstrap, validation and lab helpers
├── compose.yaml                 # Aegis-SOC integration services
└── README.md
```

## License

Original Aegis-SOC integration code and documentation are licensed under MIT (see `LICENSE`). Included components retain their own license terms and copyright notices. See `THIRD_PARTY_NOTICES.md` and the individual component license files. The root MIT license does not replace or relicense separately licensed component source.
