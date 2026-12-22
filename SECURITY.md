# Security policy

## Scope

Aegis-SOC is a local-first development and training platform. It is not a certified production SOC service. Report vulnerabilities in this repository's own integration code through a private security advisory or a responsible disclosure channel to the maintainer.

## Supported versions

Security fixes are currently intended for the latest `main` branch and tagged releases after the first release.

## Reporting

Do not publish exploit details, secrets, raw endpoint logs or personal data in public issues. Provide a minimal reproduction, affected commit, impact and suggested mitigation using a private channel where available.

## Operational safeguards

- Use a dedicated least-privilege Wazuh Indexer account for polling.
- Keep the Indexer API bound to loopback or a protected private network.
- Use strong API, database and Redis secrets.
- Keep `.env`, certificates, keys and raw logs out of Git.
- Treat endpoint telemetry, Sigma metadata and retrieved documents as untrusted content.
- Do not grant the model shell, PowerShell, arbitrary HTTP, Wazuh response or endpoint-management tools.
- Human approval is required for response actions. This release does not implement autonomous response.
