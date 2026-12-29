-- 001_initial.sql: Zero-CGO SQLite schema for Galt Phase 1.
-- Executed atomically inside an IMMEDIATE transaction on the single-connection
-- writer pool before the read-only pool is opened.

CREATE TABLE meta (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version INTEGER NOT NULL,
    embed_model    TEXT    NOT NULL,
    embed_dim      INTEGER NOT NULL CHECK (embed_dim >= 1 AND embed_dim <= 8192),
    created_at     TEXT    NOT NULL,
    updated_at     TEXT    NOT NULL
) STRICT;

CREATE TABLE providers (
    id              TEXT    PRIMARY KEY NOT NULL,
    kind            TEXT    NOT NULL CHECK (kind IN ('local', 'subscription_cli', 'metered_api', 'system')),
    tos_class       TEXT    NOT NULL CHECK (tos_class IN ('open_permissive', 'user_local', 'proprietary')),
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at      TEXT    CHECK (
        expires_at IS NULL OR
        expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'
    ),
    monthly_cap_usd REAL    NOT NULL DEFAULT 0.0 CHECK (monthly_cap_usd >= 0.0),
    spent_month_usd REAL    NOT NULL DEFAULT 0.0 CHECK (spent_month_usd >= 0.0),
    spend_month     TEXT    NOT NULL DEFAULT '',
    cold_start_toks INTEGER NOT NULL DEFAULT 0 CHECK (cold_start_toks >= 0),
    updated_at      TEXT    NOT NULL
) STRICT;

-- Built-in system origin rows so Cartridge seeds and user-authored recipes
-- always satisfy a strict origin_provider foreign key without appearing in
-- EligibleProviders (which filters out kind = 'system' and enabled = 0).
INSERT INTO providers (id, kind, tos_class, enabled, monthly_cap_usd, spent_month_usd, spend_month, cold_start_toks, updated_at)
VALUES
    ('system:cartridge_seed', 'system', 'open_permissive', 0, 0.0, 0.0, '', 0, '1970-01-01T00:00:00Z'),
    ('system:user_local',     'system', 'user_local',      0, 0.0, 0.0, '', 0, '1970-01-01T00:00:00Z');

-- Explicit INTEGER PRIMARY KEY (rowid_seq) aliases SQLite's internal rowid so
-- VACUUM can never renumber rowids referenced by recipes_fts and recipes_vec.
CREATE TABLE recipes (
    rowid_seq             INTEGER PRIMARY KEY AUTOINCREMENT,
    id                    TEXT    NOT NULL UNIQUE,
    sig_hash              TEXT    NOT NULL,
    title                 TEXT    NOT NULL,
    intent                TEXT    NOT NULL,
    capability_tag        TEXT    NOT NULL,
    lang_stack            TEXT    NOT NULL,
    solution_pattern      TEXT    NOT NULL,
    origin_provider       TEXT    NOT NULL REFERENCES providers(id),
    origin_model          TEXT    NOT NULL DEFAULT '',
    tos_class             TEXT    NOT NULL CHECK (tos_class IN ('open_permissive', 'user_local', 'proprietary')),
    proprietary_lineage   INTEGER NOT NULL DEFAULT 0 CHECK (proprietary_lineage IN (0, 1)),
    verify_status         TEXT    NOT NULL DEFAULT 'not_run' CHECK (verify_status IN ('not_run', 'passed', 'failed')),
    verified_pass         INTEGER NOT NULL DEFAULT 0 CHECK (
        verified_pass IN (0, 1) AND
        ((verify_status = 'passed' AND verified_pass = 1) OR (verify_status <> 'passed' AND verified_pass = 0))
    ),
    source_license        TEXT    NOT NULL,
    trainable             INTEGER NOT NULL DEFAULT 0 CHECK (trainable IN (0, 1)),
    version               INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    superseded_by         TEXT    REFERENCES recipes(id) ON DELETE SET NULL,
    status                TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'flagged', 'superseded', 'archived')),
    use_count             INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    pass_count            INTEGER NOT NULL DEFAULT 0 CHECK (pass_count >= 0),
    fail_count            INTEGER NOT NULL DEFAULT 0 CHECK (fail_count >= 0),
    flagged_fail_baseline INTEGER NOT NULL DEFAULT 0 CHECK (flagged_fail_baseline >= 0),
    avg_adapt_tokens      REAL    NOT NULL DEFAULT 0.0 CHECK (avg_adapt_tokens >= 0.0),
    last_verified_at      TEXT,
    created_at            TEXT    NOT NULL,
    updated_at            TEXT    NOT NULL,

    UNIQUE (sig_hash, version),
    CHECK (tos_class <> 'proprietary' OR proprietary_lineage = 1),
    CHECK (proprietary_lineage = 0 OR (trainable = 0 AND source_license = 'Proprietary-NoTrain')),
    CHECK (trainable = 0 OR (
        verified_pass = 1 AND proprietary_lineage = 0 AND (
            source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0') OR
            (tos_class = 'user_local' AND source_license = 'User-Authored')
        )
    ))
) STRICT;

CREATE INDEX idx_recipes_cap_status ON recipes(capability_tag, status);
CREATE INDEX idx_recipes_superseded ON recipes(superseded_by);

-- Defense-in-depth triggers on recipes: snapshot must match provider's tos_class,
-- and proprietary taint can never be cleared once set.
CREATE TRIGGER trg_recipes_clean_room_ins BEFORE INSERT ON recipes
WHEN NEW.tos_class <> (SELECT tos_class FROM providers WHERE id = NEW.origin_provider)
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: recipe tos_class must match origin_provider tos_class');
END;

CREATE TRIGGER trg_recipes_clean_room_upd BEFORE UPDATE ON recipes
WHEN (OLD.proprietary_lineage = 1 AND NEW.proprietary_lineage = 0)
  OR (OLD.tos_class = 'proprietary' AND NEW.tos_class <> 'proprietary')
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: proprietary recipe lineage is immutable');
END;

-- External-content FTS5 index over searchable recipe fields.
CREATE VIRTUAL TABLE recipes_fts USING fts5(
    title,
    intent,
    capability_tag,
    lang_stack,
    solution_pattern,
    content='recipes',
    content_rowid='rowid_seq',
    tokenize='unicode61'
);

CREATE TRIGGER trg_recipes_ai AFTER INSERT ON recipes BEGIN
    INSERT INTO recipes_fts(rowid, title, intent, capability_tag, lang_stack, solution_pattern)
    VALUES (new.rowid_seq, new.title, new.intent, new.capability_tag, new.lang_stack, new.solution_pattern);
END;

CREATE TRIGGER trg_recipes_ad AFTER DELETE ON recipes BEGIN
    INSERT INTO recipes_fts(recipes_fts, rowid, title, intent, capability_tag, lang_stack, solution_pattern)
    VALUES ('delete', old.rowid_seq, old.title, old.intent, old.capability_tag, old.lang_stack, old.solution_pattern);
END;

-- Scoped to text columns so execution counter updates do not re-index FTS5.
CREATE TRIGGER trg_recipes_au AFTER UPDATE OF title, intent, capability_tag, lang_stack, solution_pattern ON recipes BEGIN
    INSERT INTO recipes_fts(recipes_fts, rowid, title, intent, capability_tag, lang_stack, solution_pattern)
    VALUES ('delete', old.rowid_seq, old.title, old.intent, old.capability_tag, old.lang_stack, old.solution_pattern);
    INSERT INTO recipes_fts(rowid, title, intent, capability_tag, lang_stack, solution_pattern)
    VALUES (new.rowid_seq, new.title, new.intent, new.capability_tag, new.lang_stack, new.solution_pattern);
END;

CREATE TABLE executions (
    id                  TEXT    PRIMARY KEY NOT NULL,
    parent_execution_id TEXT    REFERENCES executions(id) ON DELETE SET NULL,
    project_name        TEXT    NOT NULL,
    task_tier           TEXT    NOT NULL,
    capability_tag      TEXT    NOT NULL,
    provider_id         TEXT    NOT NULL REFERENCES providers(id),
    model_name          TEXT    NOT NULL,
    recipe_id           TEXT    REFERENCES recipes(id) ON DELETE SET NULL,
    prompt_tokens       INTEGER NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
    output_tokens       INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    cached_tokens       INTEGER NOT NULL DEFAULT 0 CHECK (cached_tokens >= 0),
    est_cost_usd        REAL    NOT NULL DEFAULT 0.0 CHECK (est_cost_usd >= 0.0),
    tos_class           TEXT    NOT NULL CHECK (tos_class IN ('open_permissive', 'user_local', 'proprietary')),
    proprietary_lineage INTEGER NOT NULL DEFAULT 0 CHECK (proprietary_lineage IN (0, 1)),
    verify_status       TEXT    NOT NULL DEFAULT 'not_run' CHECK (verify_status IN ('not_run', 'passed', 'failed')),
    verified_pass       INTEGER NOT NULL DEFAULT 0 CHECK (
        verified_pass IN (0, 1) AND
        ((verify_status = 'passed' AND verified_pass = 1) OR (verify_status <> 'passed' AND verified_pass = 0))
    ),
    source_license      TEXT    NOT NULL,
    trainable           INTEGER NOT NULL DEFAULT 0 CHECK (trainable IN (0, 1)),
    latency_ms          INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    prompt_text         TEXT    NOT NULL DEFAULT '',
    output_text         TEXT    NOT NULL DEFAULT '',
    failure_excerpt     TEXT    NOT NULL DEFAULT '',
    created_at          TEXT    NOT NULL,

    CHECK (tos_class <> 'proprietary' OR proprietary_lineage = 1),
    CHECK (proprietary_lineage = 0 OR (trainable = 0 AND source_license = 'Proprietary-NoTrain')),
    CHECK (trainable = 0 OR (
        verified_pass = 1 AND proprietary_lineage = 0 AND (
            source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0') OR
            (tos_class = 'user_local' AND source_license = 'User-Authored')
        )
    ))
) STRICT;

CREATE INDEX idx_executions_recipe ON executions(recipe_id);
CREATE INDEX idx_executions_provider_created ON executions(provider_id, created_at);

CREATE TRIGGER trg_executions_clean_room_ins BEFORE INSERT ON executions
WHEN NEW.tos_class <> (SELECT tos_class FROM providers WHERE id = NEW.provider_id)
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: execution tos_class must match provider tos_class');
END;

CREATE TRIGGER trg_executions_clean_room_upd BEFORE UPDATE ON executions
WHEN (OLD.proprietary_lineage = 1 AND NEW.proprietary_lineage = 0)
  OR (OLD.tos_class = 'proprietary' AND NEW.tos_class <> 'proprietary')
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: proprietary execution lineage is immutable');
END;

-- Many-to-many join tracking all recipe hints (up to max_recipe_hints) injected
-- into an execution so any single proprietary recipe taints the execution output.
CREATE TABLE execution_recipes (
    execution_id TEXT    NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
    recipe_id    TEXT    NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,
    rank         INTEGER NOT NULL DEFAULT 0 CHECK (rank >= 0),
    PRIMARY KEY (execution_id, recipe_id)
) STRICT;

CREATE INDEX idx_execution_recipes_recipe ON execution_recipes(recipe_id);

CREATE TABLE review_queue (
    id         TEXT PRIMARY KEY NOT NULL,
    recipe_id  TEXT NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,
    reason     TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_review', 'resolved', 'dismissed')),
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE UNIQUE INDEX idx_review_queue_open_recipe
    ON review_queue(recipe_id) WHERE status IN ('pending', 'in_review');
