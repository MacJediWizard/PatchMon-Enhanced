package compliancemap

import (
	"slices"
	"testing"
)

func mustFramework(t *testing.T, id string) Framework {
	t.Helper()
	fw, ok := FrameworkByID(id)
	if !ok {
		t.Fatalf("framework %q missing", id)
	}
	return fw
}

func TestFrameworkIDsAndOrder(t *testing.T) {
	var ids []string
	for _, f := range Frameworks() {
		ids = append(ids, f.ID)
	}
	want := []string{"cmmc_l1", "cmmc_l2", "nist_800_171_r2", "fedramp_low", "fedramp_moderate", "fedramp_high", "nist_800_53_r5", "cis_docker"}
	if !slices.Equal(ids, want) {
		t.Fatalf("framework ids = %v, want %v", ids, want)
	}
	if _, ok := FrameworkByID("compliant"); ok {
		t.Fatal("unknown framework resolved")
	}
}

func TestNIST800171Catalog(t *testing.T) {
	fw := mustFramework(t, FrameworkNIST800171R2)
	if len(fw.Controls) != 110 {
		t.Fatalf("800-171 r2 has %d requirements, want 110", len(fw.Controls))
	}
	fams := map[string]string{}
	for _, c := range fw.Controls {
		if c.Title == "" || c.FamilyName == "" {
			t.Errorf("%s: empty title or family name", c.ID)
		}
		fams[c.Family] = c.FamilyName
	}
	if len(fams) != 14 {
		t.Fatalf("800-171 r2 has %d families, want 14: %v", len(fams), fams)
	}
	if fams["SC"] != "System and Communications Protection" || fams["PE"] != "Physical Protection" {
		t.Errorf("family names: %v", fams)
	}
	if fw.Controls[0].ID != "3.1.1" || fw.Controls[109].ID != "3.14.7" {
		t.Errorf("order: first %s last %s", fw.Controls[0].ID, fw.Controls[109].ID)
	}
}

func TestNIST800171R3ToR2Map(t *testing.T) {
	m := loadCatalog().r3ToR2
	// Rev 3 has 97 requirements; 19 are new, so 78 directly succeed a Rev 2 one.
	if len(m) != 78 {
		t.Fatalf("%d Rev 3 -> Rev 2 successors, want 78", len(m))
	}
	seen := map[string]string{}
	for r3, r2 := range m {
		if prev, dup := seen[r2]; dup {
			t.Errorf("Rev 2 %s succeeded by both %s and %s", r2, prev, r3)
		}
		seen[r2] = r3
	}
}

func TestCMMCCatalogs(t *testing.T) {
	l1 := mustFramework(t, FrameworkCMMCL1)
	l2 := mustFramework(t, FrameworkCMMCL2)
	if len(l1.Controls) != 17 {
		t.Fatalf("CMMC L1 has %d practices, want 17", len(l1.Controls))
	}
	if len(l2.Controls) != 110 {
		t.Fatalf("CMMC L2 has %d practices, want 110", len(l2.Controls))
	}
	var l1Refs []string
	for _, c := range l1.Controls {
		l1Refs = append(l1Refs, c.RefIDs[0])
	}
	if !slices.Equal(l1Refs, cmmcL1) {
		t.Errorf("L1 refs = %v", l1Refs)
	}
	if got := l1.Controls[0].ID; got != "AC.L1-3.1.1" {
		t.Errorf("first L1 id = %q", got)
	}
	if c, ok := FindControl(l2, "SC.L2-3.13.11"); !ok || c.RefIDs[0] != "3.13.11" || c.Family != "SC" {
		t.Errorf("SC.L2-3.13.11 = %+v, %v", c, ok)
	}
	if c, ok := FindControl(l1, "PE.L1-3.10.5"); !ok || c.FamilyName != "Physical Protection" {
		t.Errorf("PE.L1-3.10.5 = %+v, %v", c, ok)
	}
}

func TestFedRAMPBaselines(t *testing.T) {
	low := mustFramework(t, FrameworkFedRAMPLow)
	mod := mustFramework(t, FrameworkFedRAMPModerate)
	high := mustFramework(t, FrameworkFedRAMPHigh)
	if len(low.Controls) != 156 || len(mod.Controls) != 323 || len(high.Controls) != 410 {
		t.Fatalf("baseline sizes %d/%d/%d, want 156/323/410", len(low.Controls), len(mod.Controls), len(high.Controls))
	}
	set := func(fw Framework) map[string]bool {
		m := map[string]bool{}
		for _, c := range fw.Controls {
			// buildCatalog already refuses unknown or withdrawn ids; check the
			// resolved entry agrees.
			if got, ok := ResolveRev5(c.ID); !ok || got != c.ID {
				t.Errorf("%s: %s does not resolve to itself in Rev 5 (%q, %v)", fw.ID, c.ID, got, ok)
			}
			m[c.ID] = true
		}
		return m
	}
	ls, ms, hs := set(low), set(mod), set(high)
	for id := range ls {
		if !ms[id] {
			t.Errorf("%s in Low but not Moderate", id)
		}
	}
	for id := range ms {
		if !hs[id] {
			t.Errorf("%s in Moderate but not High", id)
		}
	}
}

func TestNIST80053Catalog(t *testing.T) {
	fw := mustFramework(t, FrameworkNIST80053R5)
	if len(fw.Controls) < 1000 {
		t.Fatalf("800-53 r5 has only %d current controls", len(fw.Controls))
	}
	fams := map[string]bool{}
	for _, c := range fw.Controls {
		fams[c.Family] = true
	}
	if len(fams) != 20 {
		t.Errorf("800-53 r5 has %d families, want 20", len(fams))
	}
	if _, ok := FindControl(fw, "AC-2(10)"); ok {
		t.Error("withdrawn AC-2(10) listed as a current control")
	}
	if c, ok := FindControl(fw, "ac-2(1)"); !ok || c.ID != "AC-2(1)" {
		t.Errorf("case-insensitive lookup of ac-2(1) = %+v, %v", c, ok)
	}
}

func TestCISDockerHasNoStaticControls(t *testing.T) {
	fw := mustFramework(t, FrameworkCISDocker)
	if len(fw.Controls) != 0 || fw.Basis != "" || fw.ProfileType != ProfileTypeDockerBench {
		t.Fatalf("cis_docker = %+v", fw)
	}
}

func TestDockerControls(t *testing.T) {
	got := DockerControls([]DockerRule{
		{RuleRef: "2.10", Title: "b", Section: "Docker daemon configuration"},
		{RuleRef: "1.1.1", Title: "a", Section: "Host Configuration"},
		{RuleRef: "2.2", Title: "c"},
		{RuleRef: "2.10", Title: "dup"},
		{RuleRef: ""},
	})
	var ids []string
	for _, c := range got {
		ids = append(ids, c.ID)
	}
	if !slices.Equal(ids, []string{"1.1.1", "2.2", "2.10"}) {
		t.Fatalf("ids = %v", ids)
	}
	if got[0].Family != "1" || got[0].FamilyName != "Host Configuration" || got[1].FamilyName != "Section 2" || got[2].Title != "b" {
		t.Errorf("controls = %+v", got)
	}
}

func TestLessDotted(t *testing.T) {
	if !lessDotted("1.2", "1.10") || lessDotted("1.10", "1.2") || !lessDotted("2", "2.1") || !lessDotted("3.1.1", "3.14.1") {
		t.Fatal("lessDotted ordering wrong")
	}
}
