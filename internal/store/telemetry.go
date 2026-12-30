package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TelemetryOutboxRow models a queued opt-in telemetry event persisted in SQLite
// with an explicit RFC3339 expires_at TTL so stale queued diagnostics auto-expire.
type TelemetryOutboxRow struct {
	Seq           int64
	EventID       string
	TelemetryTier string
	PayloadJSON   string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// EnqueueTelemetryEvent purges expired outbox rows, inserts row idempotently,
// and trims oldest rows if the outbox exceeds maxRows.
func (s *SQLite) EnqueueTelemetryEvent(ctx context.Context, row TelemetryOutboxRow, maxRows int, now time.Time) error {
	eventID := strings.TrimSpace(row.EventID)
	tier := strings.TrimSpace(row.TelemetryTier)
	payload := strings.TrimSpace(row.PayloadJSON)
	if eventID == "" || tier == "" || payload == "" {
		return errors.New("store: telemetry event_id, telemetry_tier, and payload_json are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	created := row.CreatedAt
	if created.IsZero() {
		created = now
	} else {
		created = created.UTC()
	}
	expires := row.ExpiresAt
	if expires.IsZero() {
		expires = created.Add(14 * 24 * time.Hour)
	} else {
		expires = expires.UTC()
	}
	if maxRows <= 0 {
		maxRows = 500
	}

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin telemetry enqueue tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := formatUTC(now)
	if _, err := tx.ExecContext(ctx, `DELETE FROM telemetry_outbox WHERE expires_at <= ?`, nowStr); err != nil {
		return fmt.Errorf("purge expired telemetry_outbox rows: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO telemetry_outbox (event_id, telemetry_tier, payload_json, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(event_id) DO NOTHING
	`, eventID, tier, payload, formatUTC(created), formatUTC(expires)); err != nil {
		return fmt.Errorf("insert telemetry_outbox %q: %w", eventID, err)
	}

	// Enforce bounded ring-buffer cap so offline/air-gapped pilots never accumulate unbounded rows.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM telemetry_outbox
		WHERE seq NOT IN (
			SELECT seq FROM telemetry_outbox ORDER BY seq DESC LIMIT ?
		)
	`, maxRows); err != nil {
		return fmt.Errorf("enforce telemetry_outbox ring-buffer cap (%d): %w", maxRows, err)
	}

	return tx.Commit()
}

// ListTelemetryOutbox returns up to limit non-expired queued telemetry events in FIFO order.
func (s *SQLite) ListTelemetryOutbox(ctx context.Context, limit int, now time.Time) ([]TelemetryOutboxRow, error) {
	if limit <= 0 {
		limit = 100
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	rows, err := s.reader.QueryContext(ctx, `
		SELECT seq, event_id, telemetry_tier, payload_json, created_at, expires_at
		FROM telemetry_outbox
		WHERE expires_at > ?
		ORDER BY seq ASC
		LIMIT ?
	`, formatUTC(now), limit)
	if err != nil {
		return nil, fmt.Errorf("list telemetry_outbox: %w", err)
	}
	defer rows.Close()

	var out []TelemetryOutboxRow
	for rows.Next() {
		var r TelemetryOutboxRow
		var createdStr, expiresStr string
		if err := rows.Scan(&r.Seq, &r.EventID, &r.TelemetryTier, &r.PayloadJSON, &createdStr, &expiresStr); err != nil {
			return nil, fmt.Errorf("scan telemetry_outbox row: %w", err)
		}
		r.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
		r.ExpiresAt, _ = time.Parse(timeFormatUTC, expiresStr)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate telemetry_outbox: %w", err)
	}
	return out, nil
}

// CountTelemetryOutbox returns counts of active (non-expired) and expired rows in telemetry_outbox.
func (s *SQLite) CountTelemetryOutbox(ctx context.Context, now time.Time) (active int, expired int, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	nowStr := formatUTC(now)
	if err := s.reader.QueryRowContext(ctx,
		`SELECT
			COALESCE(SUM(CASE WHEN expires_at > ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN expires_at <= ? THEN 1 ELSE 0 END), 0)
		 FROM telemetry_outbox`,
		nowStr, nowStr,
	).Scan(&active, &expired); err != nil {
		return 0, 0, fmt.Errorf("count telemetry_outbox: %w", err)
	}
	return active, expired, nil
}

// DeleteTelemetryEvents deletes flushed telemetry events by event_id (plus any expired rows).
func (s *SQLite) DeleteTelemetryEvents(ctx context.Context, eventIDs []string, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin delete telemetry_outbox tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	totalDeleted := 0
	resExp, err := tx.ExecContext(ctx, `DELETE FROM telemetry_outbox WHERE expires_at <= ?`, formatUTC(now))
	if err != nil {
		return 0, fmt.Errorf("purge expired telemetry_outbox: %w", err)
	}
	if n, _ := resExp.RowsAffected(); n > 0 {
		totalDeleted += int(n)
	}

	for _, rawID := range eventIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM telemetry_outbox WHERE event_id = ?`, id)
		if err != nil {
			return 0, fmt.Errorf("delete telemetry_outbox %q: %w", id, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			totalDeleted += int(n)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return totalDeleted, nil
}

// PurgeExpiredTelemetryOutbox deletes all rows whose expires_at <= now.
func (s *SQLite) PurgeExpiredTelemetryOutbox(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	res, err := s.writer.ExecContext(ctx, `DELETE FROM telemetry_outbox WHERE expires_at <= ?`, formatUTC(now))
	if err != nil {
		return 0, fmt.Errorf("purge expired telemetry_outbox: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// PurgeAllTelemetryOutbox clears every queued row from telemetry_outbox.
func (s *SQLite) PurgeAllTelemetryOutbox(ctx context.Context) (int, error) {
	res, err := s.writer.ExecContext(ctx, `DELETE FROM telemetry_outbox`)
	if err != nil {
		return 0, fmt.Errorf("purge all telemetry_outbox: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// GetLatestExecution retrieves the most recent execution record from SQLite (for `galt feedback submit --last`).
func (s *SQLite) GetLatestExecution(ctx context.Context) (ExecutionRecord, error) {
	var id string
	err := s.reader.QueryRowContext(ctx,
		`SELECT id FROM executions ORDER BY created_at DESC, rowid DESC LIMIT 1`,
	).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ExecutionRecord{}, fmt.Errorf("%w: no recorded executions in store.db", ErrNotFound)
		}
		return ExecutionRecord{}, fmt.Errorf("query latest execution: %w", err)
	}
	return s.GetExecution(ctx, id)
}
