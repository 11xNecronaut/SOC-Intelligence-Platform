# Component integration notes

## AegisRAG

Upstream repository: https://github.com/11xNecronaut/Aegis-Rag

The repository describes itself as an experimental AI security evaluation lab for multi-tenant RAG systems and tool-using agents. It includes attack testing, security controls, Sigma detections and MITRE ATLAS mapping. Its current README documents `make install`, `make seed`, `make run` and a local API at port 8000. Aegis-SOC treats the route contract as configurable until it is inspected in OpenAPI.

## Sigma Rule Analyzer

Upstream repository: https://github.com/11xNecronaut/sigma-rule-analyzer

The repository describes a local browser tool for Elastic-compatible NDJSON rule exploration and MITRE ATT&CK mapping. Its README documents `SIGMA_RULES_DIR`, `python3 app.py` and port 8082. Aegis-SOC can scan its rule directory for metadata but does not claim to execute Elastic queries or Sigma rules inside Wazuh.

## Wazuh Docker

Upstream repository: https://github.com/wazuh/wazuh-docker

The Wazuh Docker source is included under `lab/soc-lab/wazuh-docker`. Determine its version from the included source and image tags before deployment. Review the corresponding release notes. SOC-LAB manager and endpoint fragments must be validated against the exact deployed Wazuh version.
