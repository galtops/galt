-- 002_phase2_calibration.sql: Closed-loop bytes-per-token EWMA calibration table
-- for Phase 2 pre-flight token budgeting on closed frontier models where raw
-- GGUF/BPE vocabulary tables are not published.

CREATE TABLE model_token_calibration (
    provider_id          TEXT    NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    model_name           TEXT    NOT NULL,
    ewma_bytes_per_token REAL    NOT NULL CHECK (ewma_bytes_per_token > 0.0),
    sample_count         INTEGER NOT NULL DEFAULT 1 CHECK (sample_count >= 1),
    updated_at           TEXT    NOT NULL,
    PRIMARY KEY (provider_id, model_name)
) STRICT;
