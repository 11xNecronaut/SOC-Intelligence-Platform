# Data model

The initial integration core uses four core tables. They are created with SQLAlchemy metadata at startup; a production release should replace `create_all` with explicit Alembic migrations before changing the schema.

## `security_events`

Stores one accepted source event per SHA-256 fingerprint. The `raw_json` column preserves the received Wazuh document; `normalized_json` stores the canonical event envelope. Key searchable fields are extracted into columns for analyst lists.

## `outbox_messages`

Stores event notifications in the same transaction as event insertion. The worker publishes unsent outbox records to Redis Streams and marks them published. A duplicate Redis message is safe because consumers enforce idempotency in the database.

## `investigations`

One case per source event in this MVP. A unique constraint on `event_id` prevents duplicate cases. AI analysis, analyst verdict and analyst notes are separate columns from the source event. More advanced incident grouping will create a separate incident entity rather than overloading the event/case relationship.

## Retention

The MVP does not automatically delete records. Establish a retention policy before ingesting production telemetry. Raw event fields may contain personal data, usernames, hostnames, command lines, IP addresses or secrets accidentally written to logs. Minimize, restrict, encrypt and purge data according to the lab's requirements.


## `audit_logs`

Records case creation, completed AI analysis and analyst verdict updates. The current audit table is append-only through the application API, but a database administrator can still alter it. Production deployments should add database permissions/immutability controls and retention/backup procedures.
