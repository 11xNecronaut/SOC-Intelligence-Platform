# Investigation workflow

## Case creation

Every accepted Wazuh event is stored with:

- a stable event fingerprint;
- UTC event and ingestion timestamps;
- tenant and source identifiers;
- endpoint identity;
- Wazuh rule ID, level, description and groups;
- the normalized event envelope;
- the complete raw source object.

A case is created once per event fingerprint. The initial priority mapping is a convenience mapping from Wazuh rule level, not a calibrated risk score:

| Wazuh level | Initial priority |
|---:|---|
| 0–4 | Low |
| 5–7 | Medium |
| 8–11 | High |
| 12–16 | Critical |

Tune the mapping to your environment and document your rationale.

## AI analysis contract

The analysis system prompt explicitly tells the provider that telemetry is untrusted and that instructions inside logs must be ignored. The expected structured response contains:

- `summary`
- `observed_facts`
- `hypotheses`
- `recommended_checks`
- `mitre_attack`
- `limitations`

This is a response contract, not proof that an LLM will always obey it. The analyst must check every material claim against the raw event and independent telemetry. The current provider payload includes the source event ID and preserves the raw document; it does not assert that AI-generated claims are verified evidence.

## Human feedback

Supported verdicts:

- `true_positive`
- `false_positive`
- `benign`
- `needs_review`

Feedback records a verdict and notes. This MVP does not implement automatic endpoint isolation, remediation, account changes, ticket closure or any other response action.

## Evidence discipline

Use the following labels when expanding reports:

- **Observed:** directly present in the raw event or corroborated telemetry.
- **Inferred:** a conclusion supported by observed facts but not directly recorded.
- **Hypothesis:** a plausible explanation requiring validation.
- **Recommendation:** a proposed read-only check.

Do not label an AI confidence score as a probability unless separately calibrated and evaluated on representative data.
