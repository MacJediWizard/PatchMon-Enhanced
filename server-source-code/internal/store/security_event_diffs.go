package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// SecurityConfigDiffView is one captured, redacted change to a watched file.
type SecurityConfigDiffView struct {
	ID           string                `json:"id"`
	Path         string                `json:"path"`
	Source       string                `json:"source"`
	SHA256Before string                `json:"sha256_before"`
	SHA256After  string                `json:"sha256_after"`
	Status       string                `json:"status"`
	Lines        []security.DiffLine   `json:"lines"`
	Added        int                   `json:"added"`
	Removed      int                   `json:"removed"`
	Redacted     int                   `json:"redacted"`
	Truncated    bool                  `json:"truncated"`
	Flags        []security.ConfigFlag `json:"flags"`
	PkgNote      string                `json:"pkg_note"`
	CreatedAt    time.Time             `json:"created_at"`
	// Current is true when this change produced the file the event shows now.
	Current bool `json:"current"`
}

// Config diff lookup limits.
const (
	maxContextConfigDiffs = 5
	configDiffLookback    = time.Minute
)

// configDiffRow is the columns both diff lookups return.
type configDiffRow = db.ListHostSecurityConfigDiffsRow

// pkgNote says whether a package owns the file. It never claims no update
// happened: package change times can be unknown.
func pkgNote(pkg string) string {
	if pkg == "" {
		return "No installed package owns this file."
	}
	return "Owned by " + pkg + ". PatchMon did not see an update to " + pkg + " around this change."
}

func configDiffView(r configDiffRow, evSHA, pkg string) SecurityConfigDiffView {
	v := SecurityConfigDiffView{
		ID: r.ID, Path: r.Path, Source: r.Source, SHA256Before: r.Sha256Before, SHA256After: r.Sha256After,
		Status: r.Status, Lines: []security.DiffLine{}, Added: int(r.Added), Removed: int(r.Removed),
		Redacted: int(r.Redacted), Truncated: r.Truncated, PkgNote: pkgNote(pkg),
		CreatedAt: r.CreatedAt.Time, Current: evSHA != "" && r.Sha256After == evSHA,
	}
	if len(r.Lines) > 0 {
		var lines []security.DiffLine
		if err := json.Unmarshal(r.Lines, &lines); err == nil && lines != nil {
			v.Lines = lines
		}
	}
	v.Flags = security.ConfigFlags(r.Path, r.Source == "unit", v.Lines)
	if v.Flags == nil {
		v.Flags = []security.ConfigFlag{}
	}
	return v
}

// loadConfigDiffs fills ConfigDiffs, ExplainEligible and ExplainDigest for a
// config_drift or unit_change event. Other types get an empty list.
func loadConfigDiffs(ctx context.Context, q *db.Queries, hostID string, ev db.HostSecurityEvent, out *SecurityEventContext) error {
	out.ConfigDiffs = []SecurityConfigDiffView{}
	if ev.Type != "config_drift" && ev.Type != "unit_change" {
		return nil
	}
	var evidence map[string]any
	_ = json.Unmarshal(ev.Evidence, &evidence)
	path, sha, pkg := evStr(evidence, "path"), evStr(evidence, "sha256"), evStr(evidence, "pkg")
	if path == "" {
		return nil
	}
	var rows []configDiffRow
	// Only changes made by the time this event resolved: a resolved event
	// never shows the diffs of later events on the same file.
	until := time.Now().Add(24 * time.Hour)
	if ev.ResolvedAt.Valid {
		until = ev.ResolvedAt.Time.Add(configDiffLookback)
	}
	if ev.Type == "config_drift" {
		since := ev.FirstSeen.Time.Add(-configDiffLookback)
		list, err := q.ListHostSecurityConfigDiffs(ctx, db.ListHostSecurityConfigDiffsParams{
			HostID: hostID, Path: path, Since: pgtime.From(since), Until: pgtime.From(until), RowLimit: maxContextConfigDiffs,
		})
		if err != nil {
			return err
		}
		rows = list
	}
	// The change that produced the file the event shows is always listed,
	// even when it was first stored for an earlier event (a resend of the
	// same change keeps the first row) or fell outside the newest few.
	if sha != "" && !slices.ContainsFunc(rows, func(r configDiffRow) bool { return r.Sha256After == sha }) {
		r, err := q.GetHostSecurityConfigDiffByAfter(ctx, db.GetHostSecurityConfigDiffByAfterParams{HostID: hostID, Path: path, Sha256After: sha, Until: pgtime.From(until)})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			rows = append([]configDiffRow{configDiffRow(r)}, rows...)
		}
	}
	for _, r := range rows {
		out.ConfigDiffs = append(out.ConfigDiffs, configDiffView(r, sha, pkg))
	}
	cur := out.currentDiff()
	if cur == nil {
		return nil
	}
	out.ExplainEligible = cur.Status == security.DiffOK && hasChangedLine(cur.Lines)
	codes := make([]string, len(cur.Flags))
	for i, f := range cur.Flags {
		codes[i] = f.Code
	}
	h := sha256.Sum256([]byte(strings.Join([]string{ev.ID, cur.ID, cur.SHA256After, strings.Join(codes, ","), pkg}, "|")))
	out.ExplainDigest = hex.EncodeToString(h[:])
	return nil
}

// currentDiff is the diff that produced the file the event shows now.
func (c *SecurityEventContext) currentDiff() *SecurityConfigDiffView {
	for i := range c.ConfigDiffs {
		if c.ConfigDiffs[i].Current {
			return &c.ConfigDiffs[i]
		}
	}
	return nil
}

// CurrentDiff is the diff an explanation is about, or nil.
func (c *SecurityEventContext) CurrentDiff() *SecurityConfigDiffView { return c.currentDiff() }

func hasChangedLine(lines []security.DiffLine) bool {
	for _, l := range lines {
		if l.Op == "+" || l.Op == "-" {
			return true
		}
	}
	return false
}
