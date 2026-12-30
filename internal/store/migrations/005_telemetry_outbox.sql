-- v4 -> v5: Opt-in local telemetry outbox with bounded ring-buffer & automatic TTL expiration.
-- Zero rows are written when telemetry.mode = "off" (the default).

CREATE TABLE IF NOT EXISTS telemetry_outbox (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       TEXT    NOT NULL UNIQUE,
    telemetry_tier TEXT    NOT NULL CHECK (telemetry_tier IN ('anonymized-metrics', 'pilot-diagnostics')),
    payload_json   TEXT    NOT NULL,
    created_at     TEXT    NOT NULL,
    expires_at     TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_telemetry_outbox_expires_at ON telemetry_outbox(expires_at);
