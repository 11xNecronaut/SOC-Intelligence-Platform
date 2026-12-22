# Deployment guide

## Aegis-SOC core

1. Install Docker Engine and Compose v2.24.4 or newer.
2. Copy `.env.example` to `.env` and replace every `CHANGE_ME` value with a long random secret.
3. Use URL-safe alphanumeric values for the database and Redis passwords. Compose builds the internal connection URLs from those values automatically.
4. Start the core:

   ```bash
   docker compose up --build -d
   docker compose ps
   docker compose logs -f api worker
   ```

5. Browse `http://localhost:8090`, enter the API token, load a demo event and verify a case appears.

The API port is bound to `127.0.0.1` by default. If you change that, place authentication behind a proper reverse proxy and configure TLS, rate limiting and firewall rules.

## Wazuh single-node stack

1. Read the documentation included in `lab/soc-lab/wazuh-docker` and generate certificates/password configuration for the included source version.
2. Set Linux `vm.max_map_count` to at least `262144`.
3. Start the stack with the provided project name:

   ```bash
   bash scripts/wazuh-up.sh
   ```

   This uses Compose project name `wazuh`. The dashboard and manager API are loopback-only, agent ports remain available for your trusted lab subnet, and the Indexer is not published to the host. The poller reaches it on the shared Docker network `wazuh_default`.

5. Set `WAZUH_INDEXER_URL=https://wazuh.indexer:9200`. A dedicated read-only user and TLS CA are strongly recommended.
6. Enable the poller:

   ```bash
   docker compose --profile wazuh up --build -d wazuh-poller
   ```

To stop the Wazuh deployment, run `docker compose -p wazuh down` from `lab/soc-lab/wazuh-docker/single-node`. Avoid `down -v` unless you intentionally want to destroy lab data.

## Ollama

Run Ollama on the Docker host. Pull a local model and check the API:

```bash
ollama pull qwen3:8b
curl http://127.0.0.1:11434/api/tags
```

The worker uses `http://host.docker.internal:11434` by default. The Compose file adds the host-gateway alias for Linux. Keep Ollama bound to a trusted local interface.

## AegisRAG

Run the included app source using its documented local workflow. Inspect `http://127.0.0.1:8000/docs` to identify a supported investigation route. Configure the exact full URL in `AEGISRAG_INTEGRATION_URL` only after validating its request/response schema. If the route uses a different auth header or body schema, extend `analysis_provider.py` with an explicit adapter and tests instead of sending an arbitrary request.

## Sigma Rule Analyzer

Run the included source from `components/sigma-rule-analyzer` using its README. If its NDJSON archive is not extracted, extract it first and set `SIGMA_RULES_DIR`. Aegis-SOC's catalogue can scan a directory of `.yml`, `.yaml`, `.ndjson` and `.json` rule files; it is a simple index and not a replacement for the upstream application.

## Backups

Back up PostgreSQL and the Wazuh volumes before upgrades. Redis Streams are persistent in the bundled Compose volume, but the database outbox is the durable source for pending publication. Test restoration before treating a backup as reliable.
