-- v5 -> v6: Additive, non-destructive response-boundary provenance and
-- judge-isolation triggers on executions and recipes (columns added idempotently
-- via sqliteColumnExistsTx before these triggers are installed).

CREATE TRIGGER IF NOT EXISTS trg_executions_provenance_v6_ins BEFORE INSERT ON executions
WHEN NEW.judge_tainted NOT IN (0, 1)
  OR NEW.training_eligible NOT IN (0, 1)
  OR NEW.training_judge_eligible NOT IN (0, 1)
  OR NEW.trainable <> NEW.training_eligible
  OR (NEW.training_eligible = 1 AND (
        NEW.verified_pass <> 1
     OR NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
  OR (NEW.training_judge_eligible = 1 AND (
        NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
BEGIN
    SELECT RAISE(ABORT, 'clean-room v6 violation: execution failed origin/privacy/judge training eligibility invariants');
END;

CREATE TRIGGER IF NOT EXISTS trg_executions_provenance_v6_upd BEFORE UPDATE ON executions
WHEN NEW.judge_tainted NOT IN (0, 1)
  OR NEW.training_eligible NOT IN (0, 1)
  OR NEW.training_judge_eligible NOT IN (0, 1)
  OR (OLD.judge_tainted = 1 AND NEW.judge_tainted = 0)
  OR NEW.trainable <> NEW.training_eligible
  OR (NEW.training_eligible = 1 AND (
        NEW.verified_pass <> 1
     OR NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
  OR (NEW.training_judge_eligible = 1 AND (
        NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
BEGIN
    SELECT RAISE(ABORT, 'clean-room v6 violation: execution provenance update violated origin/privacy/judge invariants');
END;

CREATE TRIGGER IF NOT EXISTS trg_recipes_provenance_v6_ins BEFORE INSERT ON recipes
WHEN NEW.judge_tainted NOT IN (0, 1)
  OR NEW.training_eligible NOT IN (0, 1)
  OR NEW.training_judge_eligible NOT IN (0, 1)
  OR NEW.trainable <> NEW.training_eligible
  OR (NEW.training_eligible = 1 AND (
        NEW.verified_pass <> 1
     OR NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
  OR (NEW.training_judge_eligible = 1 AND (
        NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
BEGIN
    SELECT RAISE(ABORT, 'clean-room v6 violation: recipe failed origin/privacy/judge training eligibility invariants');
END;

CREATE TRIGGER IF NOT EXISTS trg_recipes_provenance_v6_upd BEFORE UPDATE ON recipes
WHEN NEW.judge_tainted NOT IN (0, 1)
  OR NEW.training_eligible NOT IN (0, 1)
  OR NEW.training_judge_eligible NOT IN (0, 1)
  OR (OLD.judge_tainted = 1 AND NEW.judge_tainted = 0)
  OR NEW.trainable <> NEW.training_eligible
  OR (NEW.training_eligible = 1 AND (
        NEW.verified_pass <> 1
     OR NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
  OR (NEW.training_judge_eligible = 1 AND (
        NEW.proprietary_lineage <> 0
     OR NEW.judge_tainted <> 0
     OR NEW.commercial_cartridge_ref <> ''
     OR NEW.source_license = 'GaltOps-Commercial'
     OR NEW.origin_class NOT IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
     OR NEW.billing_privacy_tier NOT IN ('local', 'paid_zdr')
  ))
BEGIN
    SELECT RAISE(ABORT, 'clean-room v6 violation: recipe provenance update violated origin/privacy/judge invariants');
END;

CREATE INDEX IF NOT EXISTS idx_executions_training_eligible
    ON executions (training_eligible, capability_tag, created_at);

CREATE INDEX IF NOT EXISTS idx_recipes_origin_exec
    ON recipes (origin_execution_id) WHERE origin_execution_id <> '';
