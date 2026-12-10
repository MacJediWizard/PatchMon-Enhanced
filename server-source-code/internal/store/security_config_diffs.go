package store

import (
	"context"
	"log/slog"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// secConfigDiff is a change an agent sent for a file whose event survives
// this report. Nothing here is trusted until prepareConfigDiffs checks it.
type secConfigDiff struct {
	Source       string // "config" or "unit"
	Path         string
	SHA256Before string
	SHA256After  string
	Diff         *security.ConfigDiff
	EventKey     string
}

// prepareConfigDiffs checks and re-redacts the diffs this report carries and
// returns the rows to store. A bad diff is dropped with a warning; it never
// fails the report.
func prepareConfigDiffs(ctx context.Context, q *db.Queries, hostID string, diffs []secConfigDiff) []db.InsertHostSecurityConfigDiffParams {
	if len(diffs) == 0 {
		return nil
	}
	on, err := q.GetSecurityConfigDiffsEnabled(ctx)
	if err != nil {
		slog.Warn("security: could not read the config change setting; diffs dropped", "host_id", hostID, "error", err)
		return nil
	}
	rows := make([]db.InsertHostSecurityConfigDiffParams, 0, len(diffs))
	for _, d := range diffs {
		unit := d.Source == "unit"
		if !on || !security.DiffAllowed(d.Path, unit) || security.IsPasswordFile(d.Path) {
			slog.Warn("security: agent sent content for a path PatchMon never reads; dropped", "host_id", hostID, "path", d.Path)
			continue
		}
		if err := security.ValidateDiff(d.Diff); err != nil {
			slog.Warn("security: agent sent a config change PatchMon cannot use; dropped", "host_id", hostID, "path", d.Path, "error", err)
			continue
		}
		lines, ok := security.PrepareDiff(d.Path, d.Diff)
		if !ok {
			slog.Warn("security: config change had nothing left to store; dropped", "host_id", hostID, "path", d.Path)
			continue
		}
		rows = append(rows, db.InsertHostSecurityConfigDiffParams{
			ID: uuid.NewString(), HostID: hostID, Path: d.Path, Source: d.Source,
			Sha256Before: d.Diff.FromSHA256, Sha256After: d.SHA256After, Status: d.Diff.Status, Lines: lines,
			Added: clampInt32(d.Diff.Added), Removed: clampInt32(d.Diff.Removed), Redacted: clampInt32(d.Diff.Redacted),
			Truncated: d.Diff.Truncated,
		})
	}
	return rows
}

func clampInt32(n int) int32 {
	return int32(max(0, min(n, 1<<30)))
}

// insertConfigDiffs stores each row in its own savepoint, so a row the
// database refuses drops only that diff and the report still commits. A
// resend of the same change keeps the first row.
func insertConfigDiffs(ctx context.Context, tx pgx.Tx, q *db.Queries, rows []db.InsertHostSecurityConfigDiffParams) {
	for _, r := range rows {
		sp, err := tx.Begin(ctx)
		if err != nil {
			slog.Warn("security: could not store a config change", "host_id", r.HostID, "path", r.Path, "error", err)
			continue
		}
		if err := q.WithTx(sp).InsertHostSecurityConfigDiff(ctx, r); err != nil {
			_ = sp.Rollback(ctx)
			slog.Warn("security: could not store a config change", "host_id", r.HostID, "path", r.Path, "error", err)
			continue
		}
		if err := sp.Commit(ctx); err != nil {
			slog.Warn("security: could not store a config change", "host_id", r.HostID, "path", r.Path, "error", err)
		}
	}
}
