#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WAZUH_DIR="$ROOT/lab/soc-lab/wazuh-docker/single-node"

if [ ! -f "$WAZUH_DIR/docker-compose.yml" ]; then
  echo "Included Wazuh Docker source is missing or incomplete." >&2
  exit 1
fi

if [ ! -f "$WAZUH_DIR/config/wazuh_indexer_ssl_certs/root-ca.pem" ]; then
  echo "Wazuh certificates are not generated yet. Follow the certificate-generation instructions in the included Wazuh source." >&2
  exit 1
fi

if [ "$(uname -s)" = "Linux" ]; then
  current=$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)
  if [ "$current" -lt 262144 ]; then
    echo "Set vm.max_map_count first: sudo sysctl -w vm.max_map_count=262144" >&2
    exit 1
  fi
fi

cd "$WAZUH_DIR"
docker compose -p wazuh -f docker-compose.yml -f "$ROOT/lab/soc-lab/wazuh-compose.override.yml" up -d
