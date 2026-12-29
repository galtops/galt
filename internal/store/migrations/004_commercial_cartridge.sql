-- M2 commercial Cartridge migration (v3 -> v4):
-- Enforces immutable trainable = 0 anti-laundering triggers at the SQLite storage
-- layer for GaltOps-Commercial Cartridges (columns added idempotently via ensureColumnExistsTx).

CREATE TRIGGER IF NOT EXISTS trg_executions_commercial_ins BEFORE INSERT ON executions
WHEN (NEW.source_license = 'GaltOps-Commercial' OR NEW.commercial_cartridge_ref <> '')
 AND NEW.trainable <> 0
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: GaltOps-Commercial execution cannot be trainable');
END;

CREATE TRIGGER IF NOT EXISTS trg_executions_commercial_upd BEFORE UPDATE ON executions
WHEN (OLD.source_license = 'GaltOps-Commercial' OR OLD.commercial_cartridge_ref <> '')
 AND (
     NEW.trainable <> 0
     OR (NEW.source_license <> 'GaltOps-Commercial' AND NEW.source_license <> 'Proprietary-NoTrain')
     OR (OLD.commercial_cartridge_ref <> '' AND NEW.commercial_cartridge_ref = '')
 )
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: GaltOps-Commercial execution provenance is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_recipes_commercial_ins BEFORE INSERT ON recipes
WHEN (NEW.source_license = 'GaltOps-Commercial' OR NEW.commercial_cartridge_ref <> '')
 AND NEW.trainable <> 0
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: GaltOps-Commercial recipe cannot be trainable');
END;

CREATE TRIGGER IF NOT EXISTS trg_recipes_commercial_upd BEFORE UPDATE ON recipes
WHEN (OLD.source_license = 'GaltOps-Commercial' OR OLD.commercial_cartridge_ref <> '')
 AND (
     NEW.trainable <> 0
     OR (NEW.source_license <> 'GaltOps-Commercial' AND NEW.source_license <> 'Proprietary-NoTrain')
     OR (OLD.commercial_cartridge_ref <> '' AND NEW.commercial_cartridge_ref = '')
 )
BEGIN
    SELECT RAISE(ABORT, 'clean-room violation: GaltOps-Commercial recipe provenance is immutable');
END;
