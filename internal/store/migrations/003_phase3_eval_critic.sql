-- Phase 3 migration (v2 -> v3): deterministic benchmark evaluation runs and
-- Idle-Time Critic audit trail with storage-level clean-room anti-laundering checks.

CREATE TABLE IF NOT EXISTS eval_runs (
    id                   TEXT PRIMARY KEY,
    cartridge_name       TEXT NOT NULL,
    capability_tag       TEXT NOT NULL,
    model_name           TEXT NOT NULL,
    sandbox_mode         TEXT NOT NULL,
    compare_baseline     INTEGER NOT NULL DEFAULT 0 CHECK (compare_baseline IN (0, 1)),
    total_cases          INTEGER NOT NULL CHECK (total_cases >= 0),
    baseline_passed      INTEGER NOT NULL DEFAULT 0 CHECK (baseline_passed >= 0),
    cartridge_passed     INTEGER NOT NULL DEFAULT 0 CHECK (cartridge_passed >= 0),
    baseline_pass_rate   REAL NOT NULL DEFAULT 0.0,
    cartridge_pass_rate  REAL NOT NULL DEFAULT 0.0,
    baseline_tokens      INTEGER NOT NULL DEFAULT 0 CHECK (baseline_tokens >= 0),
    cartridge_tokens     INTEGER NOT NULL DEFAULT 0 CHECK (cartridge_tokens >= 0),
    avg_tokens_saved_pct REAL NOT NULL DEFAULT 0.0,
    report_json          TEXT NOT NULL DEFAULT '{}',
    created_at           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_eval_runs_tag_created
    ON eval_runs (capability_tag, created_at DESC);

CREATE TABLE IF NOT EXISTS critic_runs (
    id                  TEXT PRIMARY KEY,
    review_id           TEXT NOT NULL REFERENCES review_queue(id) ON DELETE CASCADE,
    old_recipe_id       TEXT NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,
    new_recipe_id       TEXT REFERENCES recipes(id) ON DELETE SET NULL,
    teacher_provider    TEXT NOT NULL REFERENCES providers(id),
    teacher_model       TEXT NOT NULL,
    outcome             TEXT NOT NULL CHECK (outcome IN ('promoted', 'rejected_verify', 'error')),
    verify_status       TEXT NOT NULL CHECK (verify_status IN ('not_run', 'passed', 'failed')),
    proprietary_lineage INTEGER NOT NULL CHECK (proprietary_lineage IN (0, 1)),
    trainable           INTEGER NOT NULL CHECK (trainable IN (0, 1)),
    notes               TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    CHECK (NOT (proprietary_lineage = 1 AND trainable = 1)),
    CHECK (NOT (verify_status <> 'passed' AND trainable = 1))
);

CREATE INDEX IF NOT EXISTS idx_critic_runs_review
    ON critic_runs (review_id, created_at DESC);
