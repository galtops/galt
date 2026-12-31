package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/galtops/galt/internal/provenance"
)

var (
	// ErrProviderBudgetExceeded is returned when an atomic SQLite pre-flight
	// reservation would exceed providers.monthly_cap_usd (or monthly_cap_usd <= 0).
	ErrProviderBudgetExceeded = errors.New("store: provider monthly budget cap exceeded")

	// ErrProviderDisabledInStore is returned when reserving spend against a
	// disabled provider row in SQLite.
	ErrProviderDisabledInStore = errors.New("store: provider is disabled")

	// ErrProviderExpiredInStore is returned when reserving spend against an
	// expired provider row (expires_at <= now) in SQLite.
	ErrProviderExpiredInStore = errors.New("store: provider has expired")
)

// ReserveProviderSpend atomically checks enabled status and monthly_cap_usd
// headroom inside a serialized BEGIN IMMEDIATE writer transaction and reserves
// reserveUSD in providers.spent_month_usd BEFORE an outbound metered HTTP turn
// runs, preventing cross-process TOCTOU double-spending.
func (s *SQLite) ReserveProviderSpend(ctx context.Context, providerID string, now time.Time, reserveUSD float64) (ProviderRecord, error) {
	trimmed := strings.TrimSpace(providerID)
	if trimmed == "" {
		return ProviderRecord{}, errors.New("store: provider id is required")
	}
	if reserveUSD < 0 || math.IsNaN(reserveUSD) || math.IsInf(reserveUSD, 0) {
		return ProviderRecord{}, errors.New("store: reserveUSD must be a finite non-negative amount")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	curMonth := now.Format(monthFormatUTC)
	nowStr := formatUTC(now)

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return ProviderRecord{}, fmt.Errorf("begin reserve provider spend tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var p ProviderRecord
	var kindStr, tosStr, updatedStr string
	var enabledInt int
	var expNull sql.NullString

	err = tx.QueryRowContext(ctx, `
		SELECT id, kind, tos_class, enabled, expires_at, monthly_cap_usd, spent_month_usd, spend_month, cold_start_toks, updated_at
		FROM providers
		WHERE id = ? AND kind <> 'system'
	`, trimmed).Scan(
		&p.ID, &kindStr, &tosStr, &enabledInt, &expNull,
		&p.MonthlyCapUSD, &p.SpentMonthUSD, &p.SpendMonth, &p.ColdStartToks, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProviderRecord{}, fmt.Errorf("%w: provider %q", ErrNotFound, trimmed)
		}
		return ProviderRecord{}, fmt.Errorf("load provider %q for spend reservation: %w", trimmed, err)
	}
	p.Kind = provenance.ProviderKind(kindStr)
	p.TOSClass = provenance.TOSClass(tosStr)
	p.Enabled = enabledInt == 1
	if expNull.Valid && expNull.String != "" {
		t, parseErr := time.Parse(timeFormatUTC, expNull.String)
		if parseErr != nil {
			return p, fmt.Errorf("parse provider %q expires_at %q: %w", p.ID, expNull.String, parseErr)
		}
		p.ExpiresAt = &t
	}
	if !p.Enabled {
		return p, fmt.Errorf("%w: %s", ErrProviderDisabledInStore, trimmed)
	}
	if p.ExpiresAt != nil && !p.ExpiresAt.UTC().After(now) {
		return p, fmt.Errorf("%w: %s expired at %s", ErrProviderExpiredInStore, trimmed, formatUTC(*p.ExpiresAt))
	}

	baseSpend := p.SpentMonthUSD
	if p.SpendMonth != curMonth {
		baseSpend = 0.0
	}
	if p.MonthlyCapUSD <= 0 || baseSpend+reserveUSD > p.MonthlyCapUSD {
		p.SpentMonthUSD = baseSpend
		p.SpendMonth = curMonth
		return p, fmt.Errorf(
			"%w: %s projected $%.4f ($%.4f spent + $%.4f reserved) exceeds $%.2f cap",
			ErrProviderBudgetExceeded, trimmed, baseSpend+reserveUSD, baseSpend, reserveUSD, p.MonthlyCapUSD,
		)
	}

	newSpend := baseSpend + reserveUSD
	if _, err := tx.ExecContext(ctx, `
		UPDATE providers
		SET spent_month_usd = ?, spend_month = ?, updated_at = ?
		WHERE id = ? AND kind <> 'system'
	`, newSpend, curMonth, nowStr, trimmed); err != nil {
		return ProviderRecord{}, fmt.Errorf("persist spend reservation for %q: %w", trimmed, err)
	}

	if err := tx.Commit(); err != nil {
		return ProviderRecord{}, fmt.Errorf("commit spend reservation for %q: %w", trimmed, err)
	}

	p.SpentMonthUSD = newSpend
	p.SpendMonth = curMonth
	p.UpdatedAt = now
	return p, nil
}

// ReconcileProviderSpend atomically replaces a prior pre-flight reservation
// (reservedUSD in reservedMonth) with the actual billed turn cost (actualUSD,
// or 0 on transport error) inside a serialized BEGIN IMMEDIATE transaction.
func (s *SQLite) ReconcileProviderSpend(
	ctx context.Context,
	providerID string,
	reservedMonth string,
	now time.Time,
	reservedUSD float64,
	actualUSD float64,
) error {
	trimmed := strings.TrimSpace(providerID)
	if trimmed == "" {
		return errors.New("store: provider id is required")
	}
	if reservedUSD < 0 || actualUSD < 0 || math.IsNaN(reservedUSD) || math.IsNaN(actualUSD) || math.IsInf(reservedUSD, 0) || math.IsInf(actualUSD, 0) {
		return errors.New("store: reservedUSD and actualUSD must be finite non-negative amounts")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowStr := formatUTC(now)

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin reconcile provider spend tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var curSpent float64
	var curMonth string
	var capUSD float64
	if err := tx.QueryRowContext(ctx, `
		SELECT monthly_cap_usd, spent_month_usd, spend_month
		FROM providers
		WHERE id = ? AND kind <> 'system'
	`, trimmed).Scan(&capUSD, &curSpent, &curMonth); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: provider %q", ErrNotFound, trimmed)
		}
		return fmt.Errorf("load provider %q for spend reconciliation: %w", trimmed, err)
	}

	nowMonth := now.Format(monthFormatUTC)
	var newSpent float64
	targetMonth := nowMonth
	if curMonth != nowMonth {
		// The UTC calendar month rolled over before completion: roll the ledger to
		// nowMonth (base spend 0) and attribute the completed turn's actualUSD to nowMonth.
		newSpent = math.Max(0, actualUSD)
	} else if strings.TrimSpace(reservedMonth) == nowMonth {
		newSpent = math.Max(0, curSpent-reservedUSD+actualUSD)
	} else {
		// Another request already rolled curMonth to nowMonth after this turn reserved in reservedMonth.
		newSpent = math.Max(0, curSpent+actualUSD)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE providers
		SET spent_month_usd = ?, spend_month = ?, updated_at = ?
		WHERE id = ? AND kind <> 'system'
	`, newSpent, targetMonth, nowStr, trimmed); err != nil {
		return fmt.Errorf("reconcile provider spend for %q: %w", trimmed, err)
	}

	return tx.Commit()
}

// ClaimPendingReview atomically transitions a pending review_queue item to
// in_review so concurrent `galt critic run` processes do not double-refine
// the same flagged recipe. Returns (false, nil) if the item is no longer pending.
func (s *SQLite) ClaimPendingReview(ctx context.Context, reviewID string, now time.Time) (bool, error) {
	rid := strings.TrimSpace(reviewID)
	if rid == "" {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	staleCutoff := formatUTC(now.Add(-30 * time.Minute))
	res, err := s.writer.ExecContext(ctx, `
		UPDATE review_queue
		SET status = 'in_review', updated_at = ?
		WHERE id = ? AND (status = 'pending' OR (status = 'in_review' AND updated_at <= ?))
	`, formatUTC(now), rid, staleCutoff)
	if err != nil {
		return false, fmt.Errorf("claim pending review %q: %w", rid, err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ReleaseReviewToPending returns an in_review item back to pending after a
// non-promoting Critic attempt (rejected_verify or error).
func (s *SQLite) ReleaseReviewToPending(ctx context.Context, reviewID string, now time.Time) error {
	rid := strings.TrimSpace(reviewID)
	if rid == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	_, err := s.writer.ExecContext(ctx, `
		UPDATE review_queue
		SET status = 'pending', updated_at = ?
		WHERE id = ? AND status = 'in_review'
	`, formatUTC(now), rid)
	if err != nil {
		return fmt.Errorf("release review %q to pending: %w", rid, err)
	}
	return nil
}

// HasProprietaryFailureTrace checks the full execution history linked to recipeID
// (without a LIMIT cap) to report whether any failed execution carries proprietary taint.
func (s *SQLite) HasProprietaryFailureTrace(ctx context.Context, recipeID string) (bool, error) {
	rid := strings.TrimSpace(recipeID)
	if rid == "" {
		return false, nil
	}
	var tainted int
	err := s.reader.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(CASE WHEN e.proprietary_lineage = 1 OR e.tos_class = 'proprietary' THEN 1 ELSE 0 END), 0)
		FROM executions e
		JOIN execution_recipes er ON er.execution_id = e.id
		WHERE er.recipe_id = ? AND e.verify_status = 'failed'
	`, rid).Scan(&tainted)
	if err != nil {
		return false, fmt.Errorf("check proprietary failure history for recipe %q: %w", rid, err)
	}
	return tainted == 1, nil
}

// GetProvider fetches a single non-system provider row by ID (used for live
// pre-flight monthly USD budget checks on metered_api providers).
func (s *SQLite) GetProvider(ctx context.Context, id string) (ProviderRecord, error) {
	trimmed := strings.TrimSpace(id)
	var p ProviderRecord
	var kindStr, tosStr, updatedStr string
	var enabledInt int
	var expNull sql.NullString

	err := s.reader.QueryRowContext(ctx, `
		SELECT id, kind, tos_class, enabled, expires_at, monthly_cap_usd, spent_month_usd, spend_month, cold_start_toks, updated_at
		FROM providers
		WHERE id = ? AND kind <> 'system'
	`, trimmed).Scan(
		&p.ID, &kindStr, &tosStr, &enabledInt, &expNull,
		&p.MonthlyCapUSD, &p.SpentMonthUSD, &p.SpendMonth, &p.ColdStartToks, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ProviderRecord{}, fmt.Errorf("%w: provider %q", ErrNotFound, trimmed)
		}
		return ProviderRecord{}, fmt.Errorf("get provider %q: %w", trimmed, err)
	}
	p.Kind = provenance.ProviderKind(kindStr)
	p.TOSClass = provenance.TOSClass(tosStr)
	p.Enabled = enabledInt == 1
	if expNull.Valid && expNull.String != "" {
		if t, parseErr := time.Parse(timeFormatUTC, expNull.String); parseErr == nil {
			p.ExpiresAt = &t
		}
	}
	p.UpdatedAt, _ = time.Parse(timeFormatUTC, updatedStr)
	return p, nil
}

// RecordEvalRun persists an `galt eval` benchmark / ablation summary row.
func (s *SQLite) RecordEvalRun(ctx context.Context, r EvalRunRecord) (EvalRunRecord, error) {
	r.CartridgeName = strings.TrimSpace(r.CartridgeName)
	r.CapabilityTag = strings.TrimSpace(r.CapabilityTag)
	r.ModelName = strings.TrimSpace(r.ModelName)
	r.SandboxMode = strings.TrimSpace(r.SandboxMode)
	if r.CartridgeName == "" || r.CapabilityTag == "" || r.ModelName == "" {
		return EvalRunRecord{}, errors.New("store: eval_run cartridge_name, capability_tag, and model_name are required")
	}
	if r.SandboxMode == "" {
		r.SandboxMode = "none"
	}
	if r.TotalCases < 0 || r.BaselinePassed < 0 || r.CartridgePassed < 0 || r.BaselineTokens < 0 || r.CartridgeTokens < 0 {
		return EvalRunRecord{}, errors.New("store: eval_run counts and tokens must be non-negative")
	}
	if strings.TrimSpace(r.ID) == "" {
		id, err := newHexID()
		if err != nil {
			return EvalRunRecord{}, err
		}
		r.ID = id
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	} else {
		r.CreatedAt = r.CreatedAt.UTC()
	}
	if strings.TrimSpace(r.ReportJSON) == "" {
		r.ReportJSON = "{}"
	}

	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO eval_runs (
			id, cartridge_name, capability_tag, model_name, sandbox_mode,
			compare_baseline, total_cases, baseline_passed, cartridge_passed,
			baseline_pass_rate, cartridge_pass_rate,
			baseline_tokens, cartridge_tokens, avg_tokens_saved_pct,
			report_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		r.ID, r.CartridgeName, r.CapabilityTag, r.ModelName, r.SandboxMode,
		boolToInt(r.CompareBaseline), r.TotalCases, r.BaselinePassed, r.CartridgePassed,
		r.BaselinePassRate, r.CartridgePassRate,
		r.BaselineTokens, r.CartridgeTokens, r.AvgTokensSavedPct,
		r.ReportJSON, formatUTC(r.CreatedAt),
	)
	if err != nil {
		return EvalRunRecord{}, fmt.Errorf("insert eval_run %q: %w", r.ID, err)
	}
	return r, nil
}

// ListEvalRuns returns recent eval_runs optionally filtered by capabilityTag.
func (s *SQLite) ListEvalRuns(ctx context.Context, capabilityTag string, limit int) ([]EvalRunRecord, error) {
	tag := strings.TrimSpace(capabilityTag)
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT
			id, cartridge_name, capability_tag, model_name, sandbox_mode,
			compare_baseline, total_cases, baseline_passed, cartridge_passed,
			baseline_pass_rate, cartridge_pass_rate,
			baseline_tokens, cartridge_tokens, avg_tokens_saved_pct,
			report_json, created_at
		FROM eval_runs
		WHERE (? = '' OR capability_tag = ?)
		ORDER BY created_at DESC, id DESC
		LIMIT ?
	`, tag, tag, limit)
	if err != nil {
		return nil, fmt.Errorf("list eval_runs: %w", err)
	}
	defer rows.Close()

	var out []EvalRunRecord
	for rows.Next() {
		var r EvalRunRecord
		var cmpInt int
		var createdStr string
		if err := rows.Scan(
			&r.ID, &r.CartridgeName, &r.CapabilityTag, &r.ModelName, &r.SandboxMode,
			&cmpInt, &r.TotalCases, &r.BaselinePassed, &r.CartridgePassed,
			&r.BaselinePassRate, &r.CartridgePassRate,
			&r.BaselineTokens, &r.CartridgeTokens, &r.AvgTokensSavedPct,
			&r.ReportJSON, &createdStr,
		); err != nil {
			return nil, fmt.Errorf("scan eval_run: %w", err)
		}
		r.CompareBaseline = cmpInt == 1
		r.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListRecipeFailureContexts returns the most recent failed executions that used
// recipeID, including their ToS/proprietary lineage flags so the Idle-Time Critic
// can track whether any failure trace fed into its prompt carries proprietary taint.
func (s *SQLite) ListRecipeFailureContexts(ctx context.Context, recipeID string, limit int) ([]RecipeFailureContext, error) {
	rid := strings.TrimSpace(recipeID)
	if rid == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 5
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT e.id, e.prompt_text, e.failure_excerpt, e.tos_class, e.proprietary_lineage, e.created_at
		FROM executions e
		JOIN execution_recipes er ON er.execution_id = e.id
		WHERE er.recipe_id = ? AND e.verify_status = 'failed'
		ORDER BY e.created_at DESC, e.id DESC
		LIMIT ?
	`, rid, limit)
	if err != nil {
		return nil, fmt.Errorf("list failure contexts for recipe %q: %w", rid, err)
	}
	defer rows.Close()

	var out []RecipeFailureContext
	for rows.Next() {
		var fc RecipeFailureContext
		var tosStr, createdStr string
		var lineageInt int
		if err := rows.Scan(&fc.ExecutionID, &fc.PromptText, &fc.FailureExcerpt, &tosStr, &lineageInt, &createdStr); err != nil {
			return nil, fmt.Errorf("scan failure context: %w", err)
		}
		fc.TOSClass = provenance.TOSClass(tosStr)
		fc.ProprietaryLineage = lineageInt == 1
		fc.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
		out = append(out, fc)
	}
	return out, rows.Err()
}

// SupersedeRecipeFromCritic atomically inserts a verified v+1 refined recipe,
// marks the old recipe version as superseded, resolves the review_queue item,
// and writes an immutable critic_runs audit row.
//
// Clean-Room Anti-Laundering Invariant (ADR-001):
// If the original recipe, any failure trace injected into the Critic prompt, OR
// the teacher provider carries proprietary taint, the refined v+1 recipe is
// permanently locked to ProprietaryLineage=true, SourceLicense="Proprietary-NoTrain",
// and Trainable=false even when refined by an Apache-2.0 local teacher.
func (s *SQLite) SupersedeRecipeFromCritic(ctx context.Context, req CriticSupersedeRequest) (Recipe, CriticRunRecord, error) {
	req.ReviewID = strings.TrimSpace(req.ReviewID)
	req.OldRecipeID = strings.TrimSpace(req.OldRecipeID)
	req.TeacherProvider = strings.TrimSpace(req.TeacherProvider)
	req.TeacherModel = strings.TrimSpace(req.TeacherModel)
	req.NewSolutionPattern = strings.TrimSpace(req.NewSolutionPattern)

	if req.ReviewID == "" || req.OldRecipeID == "" || req.TeacherProvider == "" || req.TeacherModel == "" {
		return Recipe{}, CriticRunRecord{}, errors.New("store: review_id, old_recipe_id, teacher_provider, and teacher_model are required")
	}
	if req.VerifyStatus != provenance.VerifyPassed {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("store: critic superseding requires verify_status=%q, got %q", provenance.VerifyPassed, req.VerifyStatus)
	}
	if req.NewSolutionPattern == "" {
		return Recipe{}, CriticRunRecord{}, errors.New("store: refined solution_pattern is required")
	}

	var vecBlob []byte
	if len(req.Embedding) > 0 {
		var err error
		vecBlob, err = s.serializeAndValidateVector(req.Embedding)
		if err != nil {
			return Recipe{}, CriticRunRecord{}, err
		}
	}

	now := req.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowStr := formatUTC(now)

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("begin critic supersede tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Load old recipe inside the writer transaction and ensure it is still flagged.
	oldRec, err := scanRecipeRow(tx.QueryRowContext(ctx, recipeSelectColumns+` FROM recipes WHERE id = ?`, req.OldRecipeID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Recipe{}, CriticRunRecord{}, fmt.Errorf("%w: recipe %q", ErrNotFound, req.OldRecipeID)
		}
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("load old recipe %q: %w", req.OldRecipeID, err)
	}
	if oldRec.Status == RecipeStatusSuperseded || oldRec.Status == RecipeStatusArchived {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("store: recipe %q already has terminal status %q", req.OldRecipeID, oldRec.Status)
	}

	// 2. Verify review_queue entry matches old_recipe_id and is still open (pending or in_review).
	var revRecipeID, revStatus string
	if err := tx.QueryRowContext(ctx, `SELECT recipe_id, status FROM review_queue WHERE id = ?`, req.ReviewID).Scan(&revRecipeID, &revStatus); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Recipe{}, CriticRunRecord{}, fmt.Errorf("%w: review_queue %q", ErrNotFound, req.ReviewID)
		}
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("load review_queue %q: %w", req.ReviewID, err)
	}
	if revRecipeID != req.OldRecipeID {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("store: review_queue %q belongs to recipe %q, not %q", req.ReviewID, revRecipeID, req.OldRecipeID)
	}
	if ReviewStatus(revStatus) != ReviewPending && ReviewStatus(revStatus) != ReviewInReview {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("store: review_queue %q is already %q", req.ReviewID, revStatus)
	}

	// 3. Load teacher provider Kind and ToS class.
	var teacherKindStr, teacherTOSStr string
	if err := tx.QueryRowContext(ctx, `SELECT kind, tos_class FROM providers WHERE id = ? AND kind <> 'system'`, req.TeacherProvider).Scan(&teacherKindStr, &teacherTOSStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Recipe{}, CriticRunRecord{}, fmt.Errorf("%w: teacher provider %q", ErrNotFound, req.TeacherProvider)
		}
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("load teacher provider %q: %w", req.TeacherProvider, err)
	}
	teacherTOS := provenance.TOSClass(teacherTOSStr)

	// 4. Also inspect SQLite's own failed executions linked to old_recipe_id so
	// caller omissions of TaintedByFailureTraces can never launder taint!
	var dbFailureTaint, dbCommercialFailureTaint, dbJudgeFailureTaint int
	if err := tx.QueryRowContext(ctx, `
		SELECT
			COALESCE(MAX(CASE WHEN e.proprietary_lineage = 1 OR e.tos_class = 'proprietary' THEN 1 ELSE 0 END), 0),
			COALESCE(MAX(CASE WHEN e.source_license = 'GaltOps-Commercial' OR e.commercial_cartridge_ref <> '' THEN 1 ELSE 0 END), 0),
			COALESCE(MAX(CASE WHEN e.judge_tainted = 1 THEN 1 ELSE 0 END), 0)
		FROM executions e
		JOIN execution_recipes er ON er.execution_id = e.id
		WHERE er.recipe_id = ? AND e.verify_status = 'failed'
	`, req.OldRecipeID).Scan(&dbFailureTaint, &dbCommercialFailureTaint, &dbJudgeFailureTaint); err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("inspect failure taint for recipe %q: %w", req.OldRecipeID, err)
	}

	tainted := req.TaintedByFailureTraces ||
		dbFailureTaint == 1 ||
		oldRec.ProprietaryLineage ||
		oldRec.TOSClass == provenance.TOSProprietary ||
		teacherTOS == provenance.TOSProprietary

	judgeTainted := dbJudgeFailureTaint == 1 || oldRec.JudgeTainted

	commercialTainted := dbCommercialFailureTaint == 1 ||
		oldRec.SourceLicense == provenance.LicenseGaltOpsCommercial ||
		strings.TrimSpace(oldRec.CommercialCartridgeRef) != ""

	effOrigin, effPrivacy := resolveStoreOriginAndPrivacy(
		req.TeacherProvider, provenance.ProviderKind(teacherKindStr), teacherTOS,
		req.TeacherModel, "", "", false,
	)

	dec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        teacherTOS,
		OriginClass:        effOrigin,
		BillingPrivacyTier: effPrivacy,
		ModelName:          req.TeacherModel,
		ServedModelVersion: req.TeacherModel,
		DeclaredLicense:    oldRec.SourceLicense,
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: !tainted && !commercialTainted && !judgeTainted,
		ProprietaryTainted: tainted,
		CommercialTainted:  commercialTainted,
		JudgeTainted:       judgeTainted,
		LicensePolicy:      s.LicensePolicy(),
	})
	if err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("evaluate critic provenance: %w", err)
	}

	newTitle := strings.TrimSpace(req.NewTitle)
	if newTitle == "" {
		newTitle = oldRec.Title
	}
	newIntent := strings.TrimSpace(req.NewIntent)
	if newIntent == "" {
		newIntent = oldRec.Intent
	}
	newSig := ComputeRecipeSigHash(oldRec.CapabilityTag, oldRec.LangStack, newTitle, newIntent, req.NewSolutionPattern)

	// Determine next available version >= oldRec.Version + 1 for newSig.
	nextVer := oldRec.Version + 1
	var maxExistingVer int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM recipes WHERE sig_hash = ?`, newSig).Scan(&maxExistingVer); err == nil && maxExistingVer >= nextVer {
		nextVer = maxExistingVer + 1
	}

	newRecID, err := newHexID()
	if err != nil {
		return Recipe{}, CriticRunRecord{}, err
	}
	criticID, err := newHexID()
	if err != nil {
		return Recipe{}, CriticRunRecord{}, err
	}

	var newRowSeq int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO recipes (
			id, sig_hash, title, intent, capability_tag, lang_stack, solution_pattern,
			origin_provider, origin_model, origin_execution_id,
			origin_class, billing_privacy_tier, requested_model, served_model_version, license_ref,
			tos_class, proprietary_lineage, judge_tainted,
			verify_status, verified_pass, source_license, trainable,
			training_eligible, training_judge_eligible,
			commercial_cartridge_ref, commercial_bundle_serial,
			version, superseded_by, status,
			use_count, pass_count, fail_count, flagged_fail_baseline, avg_adapt_tokens,
			last_verified_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'active', 0, 1, 0, 0, 0.0, ?, ?, ?)
		RETURNING rowid_seq
	`,
		newRecID, newSig, newTitle, newIntent, oldRec.CapabilityTag, oldRec.LangStack, req.NewSolutionPattern,
		req.TeacherProvider, req.TeacherModel,
		string(dec.OriginClass), string(dec.BillingPrivacyTier), req.TeacherModel, req.TeacherModel, dec.LicenseRef,
		string(dec.TOSClass), boolToInt(dec.ProprietaryLineage), boolToInt(dec.JudgeTainted),
		string(dec.VerifyStatus), boolToInt(dec.VerifiedPass), dec.SourceLicense, boolToInt(dec.Trainable),
		boolToInt(dec.TrainingEligible), boolToInt(dec.TrainingJudgeEligible),
		oldRec.CommercialCartridgeRef, oldRec.CommercialBundleSerial,
		nextVer, nowStr, nowStr, nowStr,
	).Scan(&newRowSeq)
	if err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("insert refined recipe v%d: %w", nextVer, err)
	}

	if len(vecBlob) > 0 {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recipes_vec (rowid, embedding) VALUES (?, ?)`,
			newRowSeq, vecBlob,
		); err != nil {
			return Recipe{}, CriticRunRecord{}, fmt.Errorf("insert refined recipe vector: %w", err)
		}
	}

	// Mark old recipe superseded and snapshot its fail_count baseline.
	if _, err := tx.ExecContext(ctx, `
		UPDATE recipes
		SET status = 'superseded',
		    superseded_by = ?,
		    flagged_fail_baseline = fail_count,
		    updated_at = ?
		WHERE id = ?
	`, newRecID, nowStr, req.OldRecipeID); err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("mark old recipe superseded: %w", err)
	}

	notes := strings.TrimSpace(req.Notes)
	if notes == "" {
		notes = fmt.Sprintf("superseded by v%d (%s)", nextVer, newRecID)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE review_queue
		SET status = 'resolved', notes = ?, updated_at = ?
		WHERE id = ?
	`, notes, nowStr, req.ReviewID); err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("resolve review_queue %q: %w", req.ReviewID, err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO critic_runs (
			id, review_id, old_recipe_id, new_recipe_id,
			teacher_provider, teacher_model, outcome, verify_status,
			proprietary_lineage, trainable, notes, created_at
		) VALUES (?, ?, ?, ?, ?, ?, 'promoted', ?, ?, ?, ?, ?)
	`,
		criticID, req.ReviewID, req.OldRecipeID, newRecID,
		req.TeacherProvider, req.TeacherModel, string(dec.VerifyStatus),
		boolToInt(dec.ProprietaryLineage), boolToInt(dec.Trainable), notes, nowStr,
	); err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("insert critic_runs row: %w", err)
	}

	newRec, err := scanRecipeRow(tx.QueryRowContext(ctx, recipeSelectColumns+` FROM recipes WHERE id = ?`, newRecID))
	if err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("reload refined recipe: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Recipe{}, CriticRunRecord{}, fmt.Errorf("commit critic supersede tx: %w", err)
	}

	return newRec, CriticRunRecord{
		ID:                 criticID,
		ReviewID:           req.ReviewID,
		OldRecipeID:        req.OldRecipeID,
		NewRecipeID:        newRecID,
		TeacherProvider:    req.TeacherProvider,
		TeacherModel:       req.TeacherModel,
		Outcome:            CriticOutcomePromoted,
		VerifyStatus:       dec.VerifyStatus,
		ProprietaryLineage: dec.ProprietaryLineage,
		Trainable:          dec.Trainable,
		Notes:              notes,
		CreatedAt:          now,
	}, nil
}

// RecordCriticAttempt logs a non-promoting Critic attempt (rejected_verify or error)
// without altering the flagged recipe or closing the review_queue item.
func (s *SQLite) RecordCriticAttempt(ctx context.Context, rec CriticRunRecord) (CriticRunRecord, error) {
	rec.ReviewID = strings.TrimSpace(rec.ReviewID)
	rec.OldRecipeID = strings.TrimSpace(rec.OldRecipeID)
	rec.TeacherProvider = strings.TrimSpace(rec.TeacherProvider)
	rec.TeacherModel = strings.TrimSpace(rec.TeacherModel)
	if rec.ReviewID == "" || rec.OldRecipeID == "" || rec.TeacherProvider == "" || rec.TeacherModel == "" {
		return CriticRunRecord{}, errors.New("store: critic attempt requires review_id, old_recipe_id, teacher_provider, and teacher_model")
	}
	if rec.Outcome == "" {
		rec.Outcome = CriticOutcomeError
	}
	if rec.VerifyStatus == "" {
		rec.VerifyStatus = provenance.VerifyNotRun
	}
	// Non-promoted attempts are never trainable.
	rec.Trainable = false
	if strings.TrimSpace(rec.ID) == "" {
		id, err := newHexID()
		if err != nil {
			return CriticRunRecord{}, err
		}
		rec.ID = id
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}

	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO critic_runs (
			id, review_id, old_recipe_id, new_recipe_id,
			teacher_provider, teacher_model, outcome, verify_status,
			proprietary_lineage, trainable, notes, created_at
		) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, 0, ?, ?)
	`,
		rec.ID, rec.ReviewID, rec.OldRecipeID,
		rec.TeacherProvider, rec.TeacherModel, string(rec.Outcome), string(rec.VerifyStatus),
		boolToInt(rec.ProprietaryLineage), strings.TrimSpace(rec.Notes), formatUTC(rec.CreatedAt),
	)
	if err != nil {
		return CriticRunRecord{}, fmt.Errorf("insert non-promoted critic_run: %w", err)
	}
	return rec, nil
}

// ListCleanRoomTrainingExecutions returns ONLY executions meeting ADR-001's
// strict clean-room training export predicate.
func (s *SQLite) ListCleanRoomTrainingExecutions(ctx context.Context, capabilityTag string, limit int) ([]ExecutionRecord, error) {
	tag := strings.TrimSpace(capabilityTag)
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT
			id, parent_execution_id, project_name, task_tier, capability_tag,
			provider_id, model_name, requested_model, served_model_version, recipe_id,
			prompt_tokens, output_tokens, cached_tokens, est_cost_usd,
			origin_class, billing_privacy_tier, license_ref,
			tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass,
			source_license, trainable, training_eligible, training_judge_eligible,
			commercial_cartridge_ref, commercial_bundle_serial,
			latency_ms, prompt_text, output_text, failure_excerpt, created_at
		FROM executions
		WHERE trainable = 1
		  AND training_eligible = 1
		  AND judge_tainted = 0
		  AND verified_pass = 1
		  AND verify_status = 'passed'
		  AND proprietary_lineage = 0
		  AND commercial_cartridge_ref = ''
		  AND tos_class IN ('open_permissive', 'user_local')
		  AND origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		  AND billing_privacy_tier IN ('local', 'paid_zdr')
		  AND source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
		  AND (? = '' OR capability_tag = ?)
		ORDER BY created_at ASC, id ASC
		LIMIT ?
	`, tag, tag, limit)
	if err != nil {
		return nil, fmt.Errorf("list clean-room training executions: %w", err)
	}
	defer rows.Close()

	var out []ExecutionRecord
	for rows.Next() {
		var e ExecutionRecord
		var parentNull, recNull sql.NullString
		var originStr, privacyStr, tosStr, verStatusStr, createdStr string
		var lineageInt, judgeTaintInt, verPassInt, trainInt, trainEligInt, judgeEligInt int
		if err := rows.Scan(
			&e.ID, &parentNull, &e.ProjectName, &e.TaskTier, &e.CapabilityTag,
			&e.ProviderID, &e.ModelName, &e.RequestedModel, &e.ServedModelVersion, &recNull,
			&e.PromptTokens, &e.OutputTokens, &e.CachedTokens, &e.EstCostUSD,
			&originStr, &privacyStr, &e.LicenseRef,
			&tosStr, &lineageInt, &judgeTaintInt, &verStatusStr, &verPassInt,
			&e.SourceLicense, &trainInt, &trainEligInt, &judgeEligInt,
			&e.CommercialCartridgeRef, &e.CommercialBundleSerial,
			&e.LatencyMS, &e.PromptText, &e.OutputText, &e.FailureExcerpt, &createdStr,
		); err != nil {
			return nil, fmt.Errorf("scan clean-room execution: %w", err)
		}
		e.ParentExecutionID = parentNull.String
		e.RecipeID = recNull.String
		e.OriginClass = provenance.OriginClass(originStr)
		e.BillingPrivacyTier = provenance.BillingPrivacyTier(privacyStr)
		e.TOSClass = provenance.TOSClass(tosStr)
		e.ProprietaryLineage = lineageInt == 1
		e.JudgeTainted = judgeTaintInt == 1
		e.VerifyStatus = provenance.VerifyStatus(verStatusStr)
		e.VerifiedPass = verPassInt == 1
		e.Trainable = trainInt == 1
		e.TrainingEligible = trainEligInt == 1
		e.TrainingJudgeEligible = judgeEligInt == 1
		e.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListCleanRoomTrainingRecipes returns ONLY active recipes meeting ADR-001's
// strict clean-room training export predicate.
func (s *SQLite) ListCleanRoomTrainingRecipes(ctx context.Context, capabilityTag string, limit int) ([]Recipe, error) {
	tag := strings.TrimSpace(capabilityTag)
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.reader.QueryContext(ctx, recipeSelectColumns+`
		FROM recipes
		WHERE status = 'active'
		  AND trainable = 1
		  AND training_eligible = 1
		  AND judge_tainted = 0
		  AND verified_pass = 1
		  AND verify_status = 'passed'
		  AND proprietary_lineage = 0
		  AND commercial_cartridge_ref = ''
		  AND tos_class IN ('open_permissive', 'user_local')
		  AND origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		  AND billing_privacy_tier IN ('local', 'paid_zdr')
		  AND source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
		  AND (? = '' OR capability_tag = ?)
		ORDER BY created_at ASC, id ASC
		LIMIT ?
	`, tag, tag, limit)
	if err != nil {
		return nil, fmt.Errorf("list clean-room training recipes: %w", err)
	}
	defer rows.Close()

	var out []Recipe
	for rows.Next() {
		rec, err := scanRecipeRow(rows)
		if err != nil {
			return nil, fmt.Errorf("scan clean-room recipe: %w", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListCleanRoomDPOPairs pairs clean-room failed local executions (rejected) with
// clean-room verified child/follow-up executions (chosen) where BOTH sides have
// proprietary_lineage = 0 and permissive open/user provenance.
func (s *SQLite) ListCleanRoomDPOPairs(ctx context.Context, capabilityTag string, limit int) ([]CleanRoomDPOPair, error) {
	tag := strings.TrimSpace(capabilityTag)
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT
			chosen.capability_tag,
			chosen.prompt_text,
			chosen.output_text,
			chosen.id,
			chosen.model_name,
			chosen.source_license,
			rejected.output_text,
			rejected.id,
			rejected.model_name,
			rejected.failure_excerpt
		FROM executions chosen
		JOIN executions rejected ON chosen.parent_execution_id = rejected.id
		WHERE chosen.trainable = 1
		  AND chosen.training_eligible = 1
		  AND chosen.judge_tainted = 0
		  AND chosen.verified_pass = 1
		  AND chosen.verify_status = 'passed'
		  AND chosen.proprietary_lineage = 0
		  AND chosen.commercial_cartridge_ref = ''
		  AND chosen.tos_class IN ('open_permissive', 'user_local')
		  AND chosen.origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		  AND chosen.billing_privacy_tier IN ('local', 'paid_zdr')
		  AND chosen.source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
		  AND TRIM(chosen.output_text) <> ''
		  AND rejected.verify_status = 'failed'
		  AND rejected.proprietary_lineage = 0
		  AND rejected.judge_tainted = 0
		  AND rejected.commercial_cartridge_ref = ''
		  AND rejected.tos_class IN ('open_permissive', 'user_local')
		  AND rejected.origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		  AND rejected.billing_privacy_tier IN ('local', 'paid_zdr')
		  AND rejected.source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
		  AND TRIM(rejected.output_text) <> ''
		  AND chosen.output_text <> rejected.output_text
		  AND (? = '' OR chosen.capability_tag = ?)
		ORDER BY chosen.created_at ASC, chosen.id ASC
		LIMIT ?
	`, tag, tag, limit)
	if err != nil {
		return nil, fmt.Errorf("list clean-room DPO pairs: %w", err)
	}
	defer rows.Close()

	seenChosen := make(map[string]struct{})
	var out []CleanRoomDPOPair
	for rows.Next() {
		var p CleanRoomDPOPair
		if err := rows.Scan(
			&p.CapabilityTag, &p.PromptText,
			&p.ChosenOutput, &p.ChosenExecutionID, &p.ChosenModel, &p.ChosenLicense,
			&p.RejectedOutput, &p.RejectedExecutionID, &p.RejectedModel, &p.FailureExcerpt,
		); err != nil {
			return nil, fmt.Errorf("scan clean-room DPO pair: %w", err)
		}
		if _, dup := seenChosen[p.ChosenExecutionID]; dup {
			continue
		}
		seenChosen[p.ChosenExecutionID] = struct{}{}
		out = append(out, p)
	}
	return out, rows.Err()
}
