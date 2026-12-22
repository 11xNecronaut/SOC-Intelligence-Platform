#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="$ROOT/components/aegisrag"

if [ ! -d "$DIR/app" ]; then
  echo "AegisRAG source is missing from components/aegisrag." >&2
  exit 1
fi

cd "$DIR"
make install
make seed
exec make run
