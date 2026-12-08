package compliancemap

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed data/*.json
var dataFS embed.FS

// Framework ids are part of the API contract.
const (
	FrameworkCMMCL1          = "cmmc_l1"
	FrameworkCMMCL2          = "cmmc_l2"
	FrameworkNIST800171R2    = "nist_800_171_r2"
	FrameworkFedRAMPLow      = "fedramp_low"
	FrameworkFedRAMPModerate = "fedramp_moderate"
	FrameworkFedRAMPHigh     = "fedramp_high"
	FrameworkNIST80053R5     = "nist_800_53_r5"
	FrameworkCISDocker       = "cis_docker"
)

// Profile types whose latest results feed a framework.
const (
	ProfileTypeOpenSCAP    = "openscap"
	ProfileTypeDockerBench = "docker-bench"
)

// cmmcL1 lists the 800-171 Rev 2 requirements behind the 17 CMMC 2.0 Level 1
// practices (32 CFR 170.14(c)(2), the FAR 52.204-21 safeguards).
var cmmcL1 = []string{
	"3.1.1", "3.1.2", "3.1.20", "3.1.22", "3.5.1", "3.5.2", "3.8.3", "3.10.1", "3.10.3",
	"3.10.4", "3.10.5", "3.13.1", "3.13.5", "3.14.1", "3.14.2", "3.14.4", "3.14.5",
}

// Framework is one compliance framework and its ordered controls.
//
// Frameworks are shared, read-only values: callers must not modify Controls or
// the slices inside them.
type Framework struct {
	ID          string
	Name        string
	Source      string // the publication the controls come from, for display
	Description string
	// Basis is the reference source that maps rules to controls. It is empty
	// for cis_docker, whose controls are the Docker Bench checks themselves.
	Basis       Source
	ProfileType string
	Controls    []Control
}

// Control is one framework control.
type Control struct {
	ID         string   // display and URL id: "AC.L2-3.1.1", "3.1.1", "AC-2(1)"
	RefIDs     []string // ids in the Basis space, e.g. ["3.1.1"] or ["AC-2(1)"]
	Title      string
	Family     string
	FamilyName string
}

type entry80053 struct {
	ID         string `json:"id"`
	Family     string `json:"family"`
	FamilyName string `json:"family_name"`
	Title      string `json:"title"`
	Withdrawn  bool   `json:"withdrawn"`
	MovedTo    string `json:"moved_to"`
}

type entry800171 struct {
	ID         string `json:"id"`
	Family     string `json:"family"`
	FamilyName string `json:"family_name"`
	Title      string `json:"title"`
	Basic      bool   `json:"basic"`
}

type fedrampBaselines struct {
	Low      []string `json:"low"`
	Moderate []string `json:"moderate"`
	High     []string `json:"high"`
}

type catalog struct {
	nist53 map[string]entry80053
	// r3ToR2 maps an 800-171 Rev 3 requirement to the Rev 2 requirement it
	// directly succeeds (see gen/r3map.go).
	r3ToR2     map[string]string
	frameworks []Framework
	byID       map[string]int
}

// loadCatalog parses the embedded data once. The data is compiled in and
// checked by catalog_test.go, so a failure here is a build defect, not a
// runtime condition.
var loadCatalog = sync.OnceValue(func() *catalog {
	c, err := buildCatalog()
	if err != nil {
		panic(fmt.Sprintf("compliancemap: embedded reference data: %v", err))
	}
	return c
})

func readData(name string, into any) error {
	b, err := dataFS.ReadFile("data/" + name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func buildCatalog() (*catalog, error) {
	var nist53 []entry80053
	var nist171 []entry800171
	var fr fedrampBaselines
	if err := readData("nist_800_53_r5.json", &nist53); err != nil {
		return nil, err
	}
	if err := readData("nist_800_171_r2.json", &nist171); err != nil {
		return nil, err
	}
	if err := readData("fedramp_rev5_baselines.json", &fr); err != nil {
		return nil, err
	}
	var r3ToR2 map[string]string
	if err := readData("nist_800_171_r3_to_r2.json", &r3ToR2); err != nil {
		return nil, err
	}

	c := &catalog{nist53: make(map[string]entry80053, len(nist53)), byID: map[string]int{}}
	for _, e := range nist53 {
		c.nist53[e.ID] = e
	}
	reqs := make(map[string]entry800171, len(nist171))
	for _, r := range nist171 {
		reqs[r.ID] = r
	}
	for r3, r2 := range r3ToR2 {
		if _, ok := reqs[r2]; !ok {
			return nil, fmt.Errorf("800-171 Rev 3 %s: unknown Rev 2 requirement %q", r3, r2)
		}
	}
	c.r3ToR2 = r3ToR2

	cmmc := func(level string, ids []string) ([]Control, error) {
		out := make([]Control, 0, len(ids))
		for _, id := range ids {
			r, ok := reqs[id]
			if !ok {
				return nil, fmt.Errorf("CMMC %s: unknown 800-171 requirement %q", level, id)
			}
			out = append(out, Control{
				ID: r.Family + "." + level + "-" + r.ID, RefIDs: []string{r.ID},
				Title: r.Title, Family: r.Family, FamilyName: r.FamilyName,
			})
		}
		return out, nil
	}
	allReqIDs := make([]string, len(nist171))
	nist171Controls := make([]Control, len(nist171))
	for i, r := range nist171 {
		allReqIDs[i] = r.ID
		nist171Controls[i] = Control{ID: r.ID, RefIDs: []string{r.ID}, Title: r.Title, Family: r.Family, FamilyName: r.FamilyName}
	}
	l1, err := cmmc("L1", cmmcL1)
	if err != nil {
		return nil, err
	}
	l2, err := cmmc("L2", allReqIDs)
	if err != nil {
		return nil, err
	}

	controls80053 := func(name string, ids []string) ([]Control, error) {
		out := make([]Control, 0, len(ids))
		for _, id := range ids {
			e, ok := c.nist53[id]
			if !ok {
				return nil, fmt.Errorf("%s: unknown 800-53 control %q", name, id)
			}
			if e.Withdrawn {
				return nil, fmt.Errorf("%s: withdrawn 800-53 control %q", name, id)
			}
			out = append(out, Control{ID: e.ID, RefIDs: []string{e.ID}, Title: e.Title, Family: e.Family, FamilyName: e.FamilyName})
		}
		return out, nil
	}
	var current []string
	for _, e := range nist53 {
		if !e.Withdrawn {
			current = append(current, e.ID)
		}
	}
	low, err := controls80053("fedramp low", fr.Low)
	if err != nil {
		return nil, err
	}
	moderate, err := controls80053("fedramp moderate", fr.Moderate)
	if err != nil {
		return nil, err
	}
	high, err := controls80053("fedramp high", fr.High)
	if err != nil {
		return nil, err
	}
	all53, err := controls80053("800-53", current)
	if err != nil {
		return nil, err
	}

	const src171 = "NIST SP 800-171 Rev 2"
	const src53 = "NIST SP 800-53 Rev 5"
	c.frameworks = []Framework{
		{ID: FrameworkCMMCL1, Name: "CMMC 2.0 Level 1", Source: src171, Basis: SourceNIST800171, ProfileType: ProfileTypeOpenSCAP, Controls: l1,
			Description: "The 17 CMMC 2.0 Level 1 practices, measured through the NIST SP 800-171 Rev 2 requirements they are drawn from."},
		{ID: FrameworkCMMCL2, Name: "CMMC 2.0 Level 2", Source: src171, Basis: SourceNIST800171, ProfileType: ProfileTypeOpenSCAP, Controls: l2,
			Description: "The 110 CMMC 2.0 Level 2 practices, one for each NIST SP 800-171 Rev 2 requirement."},
		{ID: FrameworkNIST800171R2, Name: "NIST SP 800-171 Rev 2", Source: src171, Basis: SourceNIST800171, ProfileType: ProfileTypeOpenSCAP, Controls: nist171Controls,
			Description: "Security requirements for protecting Controlled Unclassified Information in nonfederal systems."},
		{ID: FrameworkFedRAMPLow, Name: "FedRAMP Rev5 Low", Source: src53, Basis: SourceNIST80053, ProfileType: ProfileTypeOpenSCAP, Controls: low,
			Description: "Controls in the FedRAMP Rev 5 Low baseline, matched exactly against NIST SP 800-53 references."},
		{ID: FrameworkFedRAMPModerate, Name: "FedRAMP Rev5 Moderate", Source: src53, Basis: SourceNIST80053, ProfileType: ProfileTypeOpenSCAP, Controls: moderate,
			Description: "Controls in the FedRAMP Rev 5 Moderate baseline, matched exactly against NIST SP 800-53 references."},
		{ID: FrameworkFedRAMPHigh, Name: "FedRAMP Rev5 High", Source: src53, Basis: SourceNIST80053, ProfileType: ProfileTypeOpenSCAP, Controls: high,
			Description: "Controls in the FedRAMP Rev 5 High baseline, matched exactly against NIST SP 800-53 references."},
		{ID: FrameworkNIST80053R5, Name: "NIST SP 800-53 Rev 5", Source: src53, Basis: SourceNIST80053, ProfileType: ProfileTypeOpenSCAP, Controls: all53,
			Description: "Every current control and enhancement in the NIST SP 800-53 Rev 5 catalog."},
		{ID: FrameworkCISDocker, Name: "CIS Docker Benchmark (Docker Bench)", Source: "Docker Bench for Security", ProfileType: ProfileTypeDockerBench,
			Description: "The checks Docker Bench ran. Coverage is limited to those checks."},
	}
	for i, f := range c.frameworks {
		c.byID[f.ID] = i
	}
	return c, nil
}

// Frameworks returns every framework in display order. cis_docker has no
// static controls; see DockerControls.
func Frameworks() []Framework {
	return loadCatalog().frameworks
}

// FrameworkByID returns the framework with the given id.
func FrameworkByID(id string) (Framework, bool) {
	c := loadCatalog()
	i, ok := c.byID[id]
	if !ok {
		return Framework{}, false
	}
	return c.frameworks[i], true
}

// ResolveRev5 maps an 800-53 id to the Rev 5 control it now lives in. SSG still
// cites Rev 4, so a control withdrawn in Rev 5 follows its moved-to link. One
// withdrawn because it was incorporated into another control is dropped: that
// is a many-to-one merge, and counting it against the absorbing control would
// overstate coverage.
func ResolveRev5(id string) (string, bool) {
	c := loadCatalog()
	for range 4 {
		e, ok := c.nist53[id]
		if !ok {
			return "", false
		}
		if !e.Withdrawn {
			return e.ID, true
		}
		if e.MovedTo == "" {
			return "", false
		}
		id = e.MovedTo
	}
	return "", false
}

// DockerRule describes a Docker Bench check seen in the latest results.
type DockerRule struct {
	RuleRef string // the check number, e.g. "2.14"
	Title   string
	Section string
}

// DockerControls builds the cis_docker controls from the checks Docker Bench
// reported. There is no static catalog because the CIS text is copyrighted;
// titles are Docker Bench's own output.
func DockerControls(rules []DockerRule) []Control {
	seen := make(map[string]bool, len(rules))
	out := make([]Control, 0, len(rules))
	for _, r := range rules {
		if r.RuleRef == "" || seen[r.RuleRef] {
			continue
		}
		seen[r.RuleRef] = true
		fam, _, _ := strings.Cut(r.RuleRef, ".")
		name := r.Section
		if name == "" {
			name = "Section " + fam
		}
		out = append(out, Control{ID: r.RuleRef, RefIDs: []string{r.RuleRef}, Title: r.Title, Family: fam, FamilyName: name})
	}
	sort.SliceStable(out, func(i, j int) bool { return lessDotted(out[i].ID, out[j].ID) })
	return out
}

// lessDotted orders dotted numeric ids numerically (1.2 < 1.10), falling back
// to string order for non-numeric parts.
func lessDotted(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		if ea == nil && eb == nil {
			if na != nb {
				return na < nb
			}
			continue
		}
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}
