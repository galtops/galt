# ADR-001: Database- and Code-Enforced Clean-Room Provenance

- **Status:** Accepted
- **Date:** 2026-12-21

## Context
Major frontier AI providers prohibit using their model outputs to train competing models. At the same time, individual developers rely on paid frontier subscriptions (`google_agy`, `cursor_agent`, `claude_cli`) alongside local open-weight models (`ollama_local`). Without structural enforcement, proprietary outputs could accidentally leak into future open-source fine-tuning datasets.

## Decision
1. Classify every configured provider with an explicit `tos_class`:
   - `open_permissive` (Apache-2.0 / MIT / CC0-1.0 open-weight models)
   - `user_local` (user-authored recipes/code)
   - `proprietary` (commercial APIs and subscription CLIs)
2. Enforce `trainable = 0` and `source_license = "Proprietary-NoTrain"` inside `store.RecordExecution()` whenever `provider.tos_class == "proprietary"` (including Tier-2 `user_cli_delegate` and Tier-3 BYOK APIs), overriding any caller-supplied value.
3. Enforce `trainable = 0` and `source_license = "GaltOps-Commercial"` (while keeping `proprietary_lineage = 0` on open-weight backends) whenever a run or interactive `galt chat` session (until `/clear`) is assisted by a commercial `.cartridge.enc` Cartridge, recording `commercial_cartridge_ref` (`<name>@<version>`) and `commercial_bundle_serial` in SQLite v4 with immutable `BEFORE INSERT`/`BEFORE UPDATE` triggers.
4. Restrict `galt export training` queries strictly to:
   ```sql
   WHERE trainable = 1
     AND verified_pass = 1
     AND proprietary_lineage = 0
     AND commercial_cartridge_ref = ''
     AND source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
   ```

## Consequences
- Users keep full productivity from paid subscriptions via their private local SQLite recipe cache.
- Published open-source micro-models (Phase 4) remain legally auditable and clean-room compliant by construction.
