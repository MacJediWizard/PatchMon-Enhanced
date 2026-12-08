package compliancemap

import (
	"log/slog"
	"os"
	"testing"
	"time"
)

// TestIndexRealContent builds the index from a real SSG release and checks it
// lines up with the embedded catalog. Point PATCHMON_SSG_CONTENT_DIR at a
// directory of ssg-*-ds.xml files to run it.
func TestIndexRealContent(t *testing.T) {
	dir := os.Getenv("PATCHMON_SSG_CONTENT_DIR")
	if dir == "" {
		t.Skip("PATCHMON_SSG_CONTENT_DIR not set")
	}
	ix := NewIndex(dir)
	started := time.Now()
	ix.Start(slog.Default())
	deadline := time.Now().Add(5 * time.Minute)
	for ix.Snapshot().Status == IndexBuilding {
		if time.Now().After(deadline) {
			t.Fatal("index still building after 5 minutes")
		}
		time.Sleep(50 * time.Millisecond)
	}
	snap := ix.Snapshot()
	t.Logf("status=%s version=%s rules=%d files=%d took=%s", snap.Status, snap.SSGVersion, snap.RulesIndexed, snap.Files, time.Since(started).Round(time.Millisecond))
	if snap.Status != IndexReady {
		t.Fatalf("status %s", snap.Status)
	}
	if snap.RulesIndexed < 500 {
		t.Errorf("only %d rules indexed", snap.RulesIndexed)
	}

	for _, fw := range Frameworks() {
		if fw.Basis == "" {
			continue
		}
		mapped := 0
		for _, c := range fw.Controls {
			if len(MappedRules(fw, ix, c)) > 0 {
				mapped++
			}
		}
		t.Logf("%-18s %3d of %4d controls have mapped rules", fw.ID, mapped, len(fw.Controls))
		if mapped == 0 {
			t.Errorf("%s: no control maps to any rule", fw.ID)
		}
	}

	// Every indexed control id must exist in the catalog, or the mapping would
	// silently lose rules.
	c := loadCatalog()
	reqs := map[string]bool{}
	for _, ctl := range mustFramework(t, FrameworkNIST800171R2).Controls {
		reqs[ctl.ID] = true
	}
	for id, r := range ix.rules {
		for _, ref := range r.Controls[SourceNIST80053] {
			if e, ok := c.nist53[ref]; !ok || e.Withdrawn {
				t.Errorf("%s: 800-53 ref %q is not a current Rev 5 control", id, ref)
			}
		}
		for _, ref := range r.Controls[SourceNIST800171] {
			if !reqs[ref] {
				t.Errorf("%s: 800-171 ref %q is not a Rev 2 requirement", id, ref)
			}
		}
	}

	r, ok := ix.Rule("accounts_maximum_age_login_defs")
	if !ok || r.Title == "" {
		t.Fatalf("accounts_maximum_age_login_defs: %+v %v", r, ok)
	}
	t.Logf("accounts_maximum_age_login_defs: %q %v", r.Title, r.Controls)
}
