.PHONY: help up down logs test validate wazuh-up poller

help:
	@echo "up         Start Aegis-SOC core"
	@echo "down       Stop Aegis-SOC core"
	@echo "logs       Tail API and worker logs"
	@echo "test       Run integration unit tests locally"
	@echo "validate   Run tests and XML validation"
	@echo "wazuh-up   Start included Wazuh stack after cert generation"
	@echo "poller     Start Wazuh poller profile"

up:
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f api worker

test:
	PYTHONPATH=apps/platform pytest -q apps/platform/tests

validate:
	bash scripts/validate-local.sh

wazuh-up:
	bash scripts/wazuh-up.sh

poller:
	docker compose --profile wazuh up --build -d wazuh-poller
