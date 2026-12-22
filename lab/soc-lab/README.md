# SOC-LAB

This is the SOC lab created for Aegis-SOC. It did not exist as a separate project before this integration package. The lab uses the official Wazuh Docker deployment for its central components and supplies endpoint configuration fragments, custom Wazuh rules and controlled event-generation scenarios.

## Lab topology

- Wazuh manager, indexer and dashboard: included Wazuh Docker source under `wazuh-docker/`. Consult its included documentation for the source version and deployment requirements.
- Windows test endpoint: Windows 10/11 VM recommended, with Wazuh agent and Sysmon.
- Linux test endpoint: Ubuntu VM or a separate Linux host, with Wazuh agent.
- Aegis-SOC: runs on the Docker host and polls the Wazuh Indexer read-only.

Do not deploy the Windows/Linux endpoint VMs on the same host as Wazuh if resource pressure makes the lab unstable. They may be separate VMs or machines on a trusted private network.

## 1. Prepare Wazuh Docker

The Wazuh Docker source is already included under `wazuh-docker/single-node`. Follow the certificate and password generation steps in the documentation included with that source before starting containers. Keep generated credentials in the upstream ignored credentials directory, never in Git.

On Linux, set the Indexer memory map count:

```bash
sudo sysctl -w vm.max_map_count=262144
```

The single-node deployment is resource intensive. Review the current official Wazuh system requirements before starting it.

## 2. Keep the Indexer private

Aegis-SOC's Wazuh poller joins the Wazuh Docker network and reaches the Indexer at `https://wazuh.indexer:9200`. The supplied `wazuh-compose.override.yml` removes the Indexer host port entirely, binds the dashboard and Wazuh manager API to loopback, and leaves agent ports available for the trusted lab subnet. It requires Docker Compose v2.24.4+.

Start Wazuh using `scripts/wazuh-up.sh` from the repository root. That script sets the Compose project name to `wazuh`, creating the `wazuh_default` network that the poller expects. Do not run the Wazuh stack under a different Compose project name unless you also update the external network name in the root `compose.yaml`.

Check the resolved configuration before starting:

```bash
cd lab/soc-lab/wazuh-docker/single-node
docker compose -p wazuh -f docker-compose.yml -f ../../wazuh-compose.override.yml config
```

The rendered config should not publish port 9200. Agent ports 1514/1515 need to be reachable only from the lab subnet; use the host firewall to restrict their source addresses.

## 3. Enrol endpoints

Use the agent installation and enrolment instructions matching the included Wazuh source version. The endpoint needs to communicate with the manager on the private lab network. Do not expose agent ports to the public internet.

### Linux fragment

Review `agents/linux/ossec.conf.fragment.xml`, merge the required `<localfile>` and `<syscheck>` blocks into the endpoint's existing `/var/ossec/etc/ossec.conf`, validate the XML, then restart the Wazuh agent. Paths differ across Linux distributions. The provided fragment assumes Ubuntu-style `/var/log/auth.log` and `/var/log/syslog`.

### Windows fragment

Install Wazuh agent and Sysmon on the Windows test VM. Merge `agents/windows/ossec.conf.fragment.xml` into the existing agent configuration. It subscribes to Security, System and Sysmon Operational channels. Restart the agent after validation.

## 4. Add lab manager rules

Copy/merge `manager/local_rules.xml` into the manager's local rules file, preserving any existing local rules. Validate XML and verify rule ID uniqueness before restarting the manager. These rules are a starter set for controlled lab data, not an exhaustive detection pack.

## 5. Generate controlled events

Linux, run on a disposable test VM:

```bash
cd lab/soc-lab
sudo bash scenarios/simulate-linux-ssh-failure.sh
```

Windows, in an elevated PowerShell session on the test VM:

```powershell
.\scenarios\Write-AegisLabEvent.ps1
```

The Windows script writes a custom event to the Application log. It does not create a real logon failure or execute a payload. The Linux script emits a synthetic sshd-style log line and does not attempt network authentication.

For an integration-only demo that does not depend on Wazuh agents, use the root README's **Load demo event** button.

## 6. Connect Indexer polling

Configure Wazuh Indexer credentials in the root `.env`. The `read_only_alert_user` value is a placeholder: create a dedicated Indexer role/user limited to read access on the alert index pattern. For a disposable local stack using its self-signed certificate, set `WAZUH_VERIFY_TLS=false`. To verify the certificate, copy the CA certificate to `lab/soc-lab/certs/root-ca.pem` and set `WAZUH_CA_CERT=/run/wazuh-certs/root-ca.pem`; that directory is mounted into the poller read-only.

From the repository root:

```bash
docker compose --profile wazuh up --build -d wazuh-poller
```

The poller re-reads a short overlap window and the API deduplicates events by fingerprint. This protects against ordinary restarts/replays. Monitor `docker compose logs -f wazuh-poller` and confirm events appear in the analyst workspace.

## Lab safety

Only use disposable systems and data you control. Do not use real malware, credential theft, destructive commands, or production endpoints for the starter scenarios. Keep raw telemetry local and remove it before sharing a public repository.
