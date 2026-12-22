# Release checklist

Before tagging a release, verify each applicable item:

- [ ] `scripts/init-submodules.sh` has been run and all submodule commits are pinned.
- [ ] `git submodule status` shows the expected AegisRAG, Sigma Analyzer and Wazuh Docker references.
- [ ] `.env` is not tracked; API, PostgreSQL, Redis and Wazuh credentials are not examples/defaults.
- [ ] `pytest` passes and XML/JSON configuration files validate.
- [ ] Docker Compose configuration renders successfully with Compose v2.24.4+.
- [ ] Synthetic event reaches the API, is persisted, and creates exactly one case after worker processing.
- [ ] Replaying the same raw alert does not create a duplicate event or case.
- [ ] Worker restart/recovery is tested with pending messages.
- [ ] Wazuh Indexer access is read-only and private to the Docker network.
- [ ] AegisRAG endpoint and payload contract have been verified against the selected upstream commit.
- [ ] Ollama failure leaves the case persisted and available for manual review.
- [ ] Analyst verdict and audit history are stored.
- [ ] No response action is available to the model.
- [ ] Wazuh, AegisRAG and Sigma Analyzer live end-to-end tests are recorded separately from unit tests.
- [ ] Third-party notices and licenses are present.
- [ ] README status and known limitations match the actual tested state.
