# Contributing

1. Open an issue describing the behaviour or design change.
2. Keep security boundaries deterministic and outside the LLM.
3. Add or update tests for code changes.
4. Never commit credentials, raw production logs or personal data.
5. Preserve component-specific licenses and notices when modifying included third-party source. Clearly document substantial local changes.
6. Run `scripts/validate-local.sh` before opening a pull request.
7. Document operational assumptions and whether an integration was tested live or only with fixtures.

Use conventional, descriptive commit messages. Avoid claiming a feature is production-ready without operational tests and a threat review.
