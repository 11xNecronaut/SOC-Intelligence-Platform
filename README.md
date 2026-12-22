# Aegis-SOC | SOC Intelligence Platform

<p align="center">
  <b>An integrated, local-first Security Operations Center platform for security event ingestion, investigation management, contextual intelligence and detection engineering.</b>
</p>

<p align="center">
  <img src="screenshots/overview.png" alt="Aegis-SOC platform overview" width="900">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-FastAPI-blue" alt="Python and FastAPI">
  <img src="https://img.shields.io/badge/Docker-Containerized-blue" alt="Docker">
  <img src="https://img.shields.io/badge/PostgreSQL-Database-blue" alt="PostgreSQL">
  <img src="https://img.shields.io/badge/Redis-Streams-red" alt="Redis Streams">
  <img src="https://img.shields.io/badge/Wazuh-SIEM%20Integration-orange" alt="Wazuh">
  <img src="https://img.shields.io/badge/MITRE-ATT%26CK-red" alt="MITRE ATT&CK">
  <img src="https://img.shields.io/badge/AI-Contextual%20Retrieval-purple" alt="Contextual retrieval">
</p>

---

## Contents

- [Overview](#overview)
- [Objectives](#objectives)
- [Features](#features)
- [Platform Components](#platform-components)
- [Architecture](#architecture)
- [Event Investigation Workflow](#event-investigation-workflow)
- [Technology Stack](#technology-stack)
- [Repository Structure](#repository-structure)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Running the Components](#running-the-components)
- [Security Design](#security-design)
- [Testing and Validation](#testing-and-validation)
- [Scope and Limitations](#scope-and-limitations)
- [Roadmap](#roadmap)
- [Screenshots](#screenshots)
- [References](#references)
- [Disclaimer](#disclaimer)
- [Author](#author)

---

## Overview

Aegis-SOC is a SOC intelligence and investigation platform designed to bring security event ingestion, investigation workflows, contextual knowledge retrieval and detection engineering into one environment.

Traditional security operations involve multiple tools for collecting endpoint telemetry, investigating alerts, reviewing detection logic and consulting security documentation. Aegis-SOC aims to connect these activities through a common investigation workflow.

The platform combines four major components:

- **Aegis-SOC Core:** The central application responsible for event ingestion, event normalization, investigation management, persistence and audit records.
- **Wazuh:** Provides endpoint security monitoring and security event telemetry through its monitoring and indexing infrastructure.
- **AegisRAG:** Provides contextual retrieval from security documentation and controlled tool access to support investigations.
- **Sigma Rule Analyzer:** Provides a separate environment for exploring detection rules, understanding detection logic and examining MITRE ATT&CK mappings.

The objective is not simply to collect alerts. It is to create a structured process in which incoming events can be recorded, investigated, enriched with relevant context and reviewed by a human analyst.

Aegis-SOC is designed as a modular platform. Each component retains its own responsibilities while communicating through defined integration points.

## Objectives

- Build a central platform for receiving and managing security events.
- Normalize incoming security events into a consistent structure.
- Maintain investigation records and case histories.
- Integrate endpoint telemetry through Wazuh.
- Use contextual retrieval to make relevant security documentation available during investigations.
- Explore detection rules and their associated MITRE ATT&CK techniques.
- Maintain an audit trail of important investigation activities.
- Separate automated processing from human analyst decisions.
- Build a modular foundation that can be extended with additional security tools.

## Features

### Centralized event ingestion

Aegis-SOC Core provides an API-based ingestion layer for receiving security events.

The platform is designed to:

- Accept incoming security events.
- Normalize event information.
- Associate events with investigation records.
- Persist event and case information.
- Handle repeated events through deduplication controls.
- Maintain a record of investigation activity.

### Investigation and case management

Security events need more than a notification. They need an investigation record that can be reviewed and followed.

The platform includes a case-oriented workflow for:

- Creating investigation cases.
- Tracking investigation status.
- Associating incoming events with cases.
- Storing contextual analysis.
- Recording analyst verdicts.
- Maintaining investigation history and audit records.

### Wazuh integration

Wazuh supplies endpoint security telemetry to the platform.

The included Wazuh deployment and SOC lab provide a foundation for:

- Monitoring Windows and Linux endpoints.
- Collecting endpoint security events.
- Forwarding relevant event information.
- Testing event ingestion and investigation workflows.
- Exploring detection scenarios in an isolated lab.

The Wazuh integration is designed to use restricted, read-only access when retrieving indexed security events.

### AegisRAG contextual intelligence

AegisRAG connects the investigation workflow with relevant security documentation through retrieval-augmented generation.

Its role includes:

- Searching available security documentation.
- Retrieving relevant policy and procedural information.
- Supplying contextual information to investigations.
- Restricting available tools through an explicit allowlist.
- Supporting multi-tenant retrieval boundaries.

AegisRAG is a contextual retrieval component. Its output should not be treated as independently verified incident analysis or as proof that a security event is malicious.

### Sigma Rule Analyzer

The included Sigma Rule Analyzer provides a separate environment for detection engineering.

It supports:

- Exploring imported Elastic-compatible detection rules.
- Searching and filtering detection content.
- Inspecting rule metadata and query logic.
- Reviewing MITRE ATT&CK associations.
- Exploring detection coverage.
- Developing and documenting custom detection rules.

### Audit and accountability

Investigation activity should remain traceable.

The platform maintains records of relevant operations, including:

- Case creation.
- Event reconciliation.
- Analysis completion.
- Analyst decisions.
- Investigation history.

Automated contextual analysis and human analyst decisions are treated as separate activities.

## Platform Components

| Component | Responsibility | Location |
|---|---|---|
| Aegis-SOC Core | Event ingestion, normalization, cases and audit | `apps/platform/` |
| AegisRAG | Contextual retrieval and controlled tools | `components/aegisrag/` |
| Sigma Rule Analyzer | Detection rule exploration and analysis | `components/sigma-rule-analyzer/` |
| Wazuh | Endpoint monitoring and security telemetry | `lab/soc-lab/wazuh-docker/` |
| SOC Lab | Windows/Linux lab and detection scenarios | `lab/soc-lab/` |

The components are included as ordinary directories in this repository. Each retains its own source code and applicable licensing.

## Architecture

Aegis-SOC uses a modular architecture in which the core application coordinates event processing and investigation management.

```mermaid
flowchart TD
    A[Windows and Linux Endpoints] --> B[Wazuh]
    B --> C[Wazuh Indexer]
    C --> D[Wazuh Integration / Event Poller]

    D --> E[Aegis-SOC Core API]
    E --> F[Event Normalization]
    F --> G[Event Persistence]
    G --> H[Investigation / Case Management]

    H --> I[Redis Streams]
    I --> J[Background Worker]

    J --> K[AegisRAG]
    K --> L[Security Documentation Retrieval]
    L --> J

    J --> M[Analysis Result]
    M --> N[Case and Audit Records]

    O[Sigma Rule Analyzer] -. Detection Engineering .-> P[Detection Rules and ATT&CK Mapping]
```

### Core processing responsibilities

| Layer | Responsibility |
|---|---|
| Event source | Generates endpoint security telemetry |
| Wazuh | Collects and processes endpoint events |
| Integration layer | Retrieves and forwards relevant events |
| Core API | Receives and normalizes events |
| PostgreSQL | Stores application records |
| Redis Streams | Supports asynchronous processing |
| Background worker | Processes investigation tasks |
| AegisRAG | Retrieves relevant security context |
| Audit layer | Records investigation activities |

### Component communication

The core platform exposes its API on port `8090`.

The separately run components use the following local ports in their documented configurations:

| Component | Local port |
|---|---:|
| Aegis-SOC Core API | 8090 |
| AegisRAG | 8000 |
| Sigma Rule Analyzer | 8082 |

These ports describe local service configurations, not public internet exposure.

## Event Investigation Workflow

The intended investigation process follows a structured sequence:

1. An endpoint generates a security event.
2. Wazuh collects and processes the event.
3. The integration layer retrieves the relevant event.
4. Aegis-SOC receives and normalizes the event.
5. The event is persisted and associated with an investigation case.
6. A background worker processes the investigation task.
7. AegisRAG retrieves relevant security documentation when configured.
8. The resulting contextual information is associated with the investigation.
9. The case becomes available for analyst review.
10. The analyst reviews the evidence and records a verdict.

```mermaid
flowchart TD
    A[Security Event] --> B[Event Ingestion]
    B --> C[Normalization]
    C --> D[Persistence]
    D --> E[Case Creation / Reconciliation]
    E --> F[Background Processing]
    F --> G[Contextual Retrieval]
    G --> H[Analysis Result]
    H --> I[Analyst Review]
    I --> J[Analyst Verdict]
    J --> K[Audit History]
```

The workflow is designed to preserve the distinction between retrieved context, automated processing and verified analyst conclusions.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application logic and event processing |
| FastAPI | Core API and service interfaces |
| PostgreSQL | Persistent application storage |
| Redis Streams | Asynchronous task processing |
| Docker Compose | Service deployment and orchestration |
| Wazuh | Endpoint monitoring and security telemetry |
| AegisRAG | Contextual document retrieval |
| Ollama | Local language model runtime |
| Sigma | Detection rule format |
| Elastic Security | Detection rule compatibility |
| MITRE ATT&CK | Adversary behaviour classification |
| HTML, CSS and JavaScript | Browser-based interfaces |

## Repository Structure

```text
Aegis-SOC/
│
├── README.md
├── README_COMPONENTS.md
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── .env.example
├── .gitignore
├── compose.yaml
├── Makefile
│
├── apps/
│   └── platform/
│       ├── aegis_soc/
│       └── tests/
│
├── components/
│   ├── aegisrag/
│   │   ├── app/
│   │   ├── tests/
│   │   └── ...
│   │
│   └── sigma-rule-analyzer/
│       ├── app/
│       ├── rules/
│       ├── tests/
│       └── ...
│
├── lab/
│   └── soc-lab/
│       ├── wazuh-docker/
│       ├── agents/
│       ├── manager/
│       └── ...
│
├── docs/
│   ├── DEPLOYMENT.md
│   ├── INTEGRATION_STATUS.md
│   ├── PUBLISH_TO_GITHUB.md
│   └── RELEASE_CHECKLIST.md
│
├── examples/
├── schemas/
└── scripts/
    ├── validate-local.sh
    ├── run-aegisrag.sh
    └── wazuh-up.sh
```

This is a high-level representation of the repository. Some component directories contain additional files and subdirectories.

## Quick Start

### Prerequisites

- Linux, Windows or macOS.
- Python 3.
- Docker Engine.
- Docker Compose v2.
- Git.
- A modern web browser.

For local contextual retrieval:

- Ollama.
- A compatible locally available language model.
- Sufficient system resources for the selected model.

For the Wazuh lab:

- Docker-compatible system.
- Required Wazuh certificates.
- Sufficient memory and storage for the monitoring stack.

### 1. Get the repository

```bash
git clone https://github.com/YOUR_USERNAME/Aegis-SOC.git
cd Aegis-SOC
```

Replace the repository URL with your own GitHub repository.

### 2. Configure the environment

Create a local environment file:

```bash
cp .env.example .env
```

Edit `.env` and configure the required application settings.

Do not publish your local `.env` file or share actual credentials.

### 3. Start the core platform

```bash
docker compose up --build -d
```

Alternatively:

```bash
make up
```

The core API is configured to use:

```text
http://127.0.0.1:8090
```

### 4. Check service status

```bash
docker compose ps
```

View application logs:

```bash
docker compose logs -f api worker
```

### 5. Stop the core platform

```bash
docker compose down
```

For detailed deployment instructions, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Configuration

Aegis-SOC uses environment-based configuration to keep deployment settings separate from application code.

Important configuration areas include:

| Configuration | Purpose |
|---|---|
| API settings | Core application configuration |
| Database settings | PostgreSQL connection |
| Redis settings | Background processing |
| Wazuh settings | Indexer integration |
| AegisRAG settings | Contextual retrieval endpoint and access |
| Ollama settings | Local model connection |
| Tool allowlist | Restricts available AegisRAG tools |

### AegisRAG integration

The integration can be configured to use a specific AegisRAG endpoint and access token.

The current local configuration restricts the available tool to:

```text
search_documents
```

The local model configuration uses Ollama.

Do not place real access tokens in documentation, screenshots, public commits or example configuration files.

### Wazuh integration

The Wazuh poller requires valid read-only Wazuh Indexer credentials.

The poller should not be started until those credentials and the required certificates are configured.

## Running the Components

### AegisRAG

The included source can be started independently:

```bash
bash scripts/run-aegisrag.sh
```

Its local service configuration uses port `8000`.

### Sigma Rule Analyzer

The Sigma Rule Analyzer is included under:

```text
components/sigma-rule-analyzer/
```

Refer to its own README for installation, rule configuration and startup instructions.

Its local interface uses port `8082`.

### Wazuh SOC Lab

The included Wazuh Docker deployment is located under:

```text
lab/soc-lab/wazuh-docker/
```

Follow the included Wazuh certificate-generation instructions before starting the deployment.

After the required certificates and host configuration are ready:

```bash
make wazuh-up
```

The SOC lab contains the foundation for Windows and Linux endpoint monitoring and security-event testing.

## Security Design

A security operations platform should not introduce new security problems while attempting to investigate existing ones.

Aegis-SOC follows several design principles:

**Human oversight**

Automated processing and contextual retrieval support the analyst. They do not replace the analyst's responsibility to evaluate evidence and make investigation decisions.

**Restricted tool access**

AegisRAG tools can be restricted through an explicit allowlist. Only the tools required for the configured workflow should be enabled.

**Read-only telemetry access**

Wazuh Indexer access is intended to use restricted, read-only credentials.

**Auditability**

Important investigation activities are recorded to support traceability and review.

**Local-first deployment**

The platform supports a locally deployed environment, including local language-model execution through Ollama.

**Separation of responsibilities**

Event collection, application processing, contextual retrieval and detection engineering remain separate components.

**No autonomous response**

The platform does not provide the language model with an unrestricted ability to execute incident-response actions.

## Testing and Validation

Aegis-SOC includes tests for its application components and integrations.

Validation areas include:

| Area | What is checked |
|---|---|
| Event ingestion | Incoming events are accepted and processed |
| Event normalization | Event information follows the expected structure |
| Persistence | Events and cases are stored |
| Deduplication | Repeated events are handled correctly |
| Background processing | Worker processing and recovery |
| Case management | Investigation records and status |
| AegisRAG integration | Endpoint and payload handling |
| Tool restrictions | Only permitted tools are available |
| Audit history | Important operations are recorded |
| Configuration | XML, JSON and application configuration validation |

Run the local validation script:

```bash
bash scripts/validate-local.sh
```

Run the core application tests:

```bash
make test
```

Test results should be recorded separately for unit tests, integration tests and live deployment tests. A passing unit test suite does not establish that every external service has been successfully deployed.

## Scope and Limitations

Aegis-SOC is an evolving security engineering project.

Its current design provides a foundation for:

- Centralized security event ingestion.
- Event normalization and persistence.
- Investigation and case management.
- Background event processing.
- Contextual retrieval from security documentation.
- Wazuh telemetry integration.
- Detection engineering through Sigma Rule Analyzer.
- Audit and investigation history.

The following limitations should be understood:

- AegisRAG provides contextual retrieval, not independent verification of incident conclusions.
- Retrieved documents may be incomplete, irrelevant or outdated.
- Detection-rule availability does not prove detection effectiveness.
- Wazuh deployment and endpoint telemetry depend on correct local configuration.
- Live integration behaviour must be validated in the actual deployment environment.
- The platform does not replace a production SIEM, EDR or incident-response team.
- No automated containment or remediation should be assumed.

## Roadmap

- [ ] Expand event-source integrations.
- [ ] Improve event normalization and enrichment.
- [ ] Expand investigation and case-management functionality.
- [ ] Improve analyst-facing investigation workflows.
- [ ] Expand MITRE ATT&CK context and coverage.
- [ ] Add more detection-engineering workflows.
- [ ] Improve integration testing across components.
- [ ] Expand Windows and Linux SOC lab scenarios.
- [ ] Improve reporting and investigation metrics.
- [ ] Strengthen deployment documentation and security validation.

## Screenshots

Screenshots will be added as the platform interface and workflows are documented.

### Platform overview

![Aegis-SOC overview](screenshots/overview.png)

### Investigation workflow

![Investigation workflow](screenshots/investigation-workflow.png)

### Event processing

![Event processing](screenshots/event-processing.png)

### Contextual intelligence

![AegisRAG integration](screenshots/aegisrag-integration.png)

Use actual screenshots from the running application before publishing this section. Do not leave placeholder images in the final repository.

## References

- [Wazuh Documentation](https://documentation.wazuh.com/)
- [Wazuh GitHub Repository](https://github.com/wazuh/wazuh)
- [AegisRAG Source Project](https://github.com/11xNecronaut/Aegis-Rag)
- [Sigma Rule Analyzer Source Project](https://github.com/11xNecronaut/sigma-rule-analyzer)
- [Sigma Specification](https://sigmahq.io/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [PostgreSQL Documentation](https://www.postgresql.org/docs/)
- [Redis Documentation](https://redis.io/docs/)
- [Ollama Documentation](https://ollama.com/)

## Disclaimer

Aegis-SOC is developed for educational purposes, defensive security research, SOC engineering and cybersecurity experimentation.

Use the platform only in environments you own or are explicitly authorized to monitor and test.

Third-party components retain their original licenses, copyright notices and applicable terms. Refer to [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution and licensing information.

---

## Author

**Dipesh**

Cybersecurity Learner | Blue Team | Security Engineering

- GitHub: [11xNecronaut](https://github.com/11xNecronaut)
- LinkedIn: [dipesh1cybersec](https://www.linkedin.com/in/dipesh1cybersec)

*Built as an ongoing exploration of SOC engineering, security automation, detection engineering and AI-assisted security operations.*
