#!/usr/bin/env bash
set -euo pipefail
python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r apps/platform/requirements.txt -r apps/platform/requirements-dev.txt
PYTHONPATH=apps/platform pytest -q apps/platform/tests
python - <<'PY'
import xml.etree.ElementTree as ET
ET.parse('lab/soc-lab/manager/local_rules.xml')
ET.parse('lab/soc-lab/agents/linux/ossec.conf.fragment.xml')
ET.parse('lab/soc-lab/agents/windows/ossec.conf.fragment.xml')
print('XML validation passed')
PY
