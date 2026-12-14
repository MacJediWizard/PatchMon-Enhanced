package handler

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

// frameworkDisclaimer accompanies every framework response. The pages show
// automated evidence against controls, never a compliance verdict.
const frameworkDisclaimer = "Automated checks cover only part of each control. Passing checks are evidence, not certification."

// frameworkInputsSource is the store call the framework pages need.
type frameworkInputsSource interface {
	LoadFrameworkInputs(ctx context.Context, profileType string, hostID *string) (*store.FrameworkInputs, error)
	LoadWatchdogEvidence(ctx context.Context, hostID *string, since time.Time) (*store.WatchdogEvidence, error)
}

// watchdogWindow is how far back resolved watchdog events count as evidence.
// Open events always count.
const watchdogWindow = 30 * 24 * time.Hour

// frameworkIndex is the SSG reference index as the handler uses it.
type frameworkIndex interface {
	compliancemap.RuleLookup
	Snapshot() compliancemap.IndexSnapshot
}

// ComplianceFrameworksHandler serves the compliance framework roll-ups: CMMC,
// NIST SP 800-171 and 800-53, FedRAMP and the CIS Docker Benchmark.
type ComplianceFrameworksHandler struct {
	inputs frameworkInputsSource
	index  frameworkIndex
}

// NewComplianceFrameworksHandler returns the handler. ix may still be building;
// until it is ready, mapped frameworks report every control as having no
// automated check.
func NewComplianceFrameworksHandler(s *store.ComplianceStore, ix *compliancemap.Index) *ComplianceFrameworksHandler {
	h := &ComplianceFrameworksHandler{inputs: s}
	if ix != nil {
		h.index = ix
	}
	return h
}

type frameworkIndexJSON struct {
	Status       compliancemap.IndexStatus `json:"status"`
	SSGVersion   *string                   `json:"ssg_version"`
	RulesIndexed int                       `json:"rules_indexed"`
	BuiltAt      *time.Time                `json:"built_at"`
}

type frameworkScopeJSON struct {
	HostID *string `json:"host_id"`
}

type frameworkSummaryJSON struct {
	ID                   string                `json:"id"`
	Name                 string                `json:"name"`
	Source               string                `json:"source"`
	Description          string                `json:"description"`
	Basis                compliancemap.Source  `json:"basis"`
	ProfileType          string                `json:"profile_type"`
	ControlsTotal        int                   `json:"controls_total"`
	Summary              compliancemap.Summary `json:"summary"`
	AutomatedCoveragePct float64               `json:"automated_coverage_pct"`
	HostsInScope         int                   `json:"hosts_in_scope"`
	HostsAssessed        int                   `json:"hosts_assessed"`
	UnmappedRules        int                   `json:"unmapped_rules"`
}

type frameworkFamilyJSON struct {
	ID      string                `json:"id"`
	Name    string                `json:"name"`
	Summary compliancemap.Summary `json:"summary"`
}

type frameworkControlJSON struct {
	ID               string                      `json:"id"`
	RefIDs           []string                    `json:"ref_ids"`
	Title            string                      `json:"title"`
	Family           string                      `json:"family"`
	FamilyName       string                      `json:"family_name"`
	Status           compliancemap.ControlStatus `json:"status"`
	RulesMapped      int                         `json:"rules_mapped"`
	RulesWithResults int                         `json:"rules_with_results"`
	HostsFailing     int                         `json:"hosts_failing"`
	HostsReview      int                         `json:"hosts_review"`
	HostsPassing     int                         `json:"hosts_passing"`
	HostsAssessed    int                         `json:"hosts_assessed"`
	HostsInScope     int                         `json:"hosts_in_scope"`
	HostCoverage     string                      `json:"host_coverage,omitempty"`
	// Watchdog summarises the security watchdog evidence for the control; nil
	// when no watchdog finding maps to it.
	Watchdog *frameworkControlWatchdogJSON `json:"watchdog,omitempty"`
}

type frameworkControlWatchdogJSON struct {
	Signals int `json:"signals"` // mapped watchdog signals
	Open    int `json:"open"`    // open events among them
	Total   int `json:"total"`   // events open or seen in the window, plus hosts carrying a factor
}

// frameworkWatchdogJSON describes the watchdog evidence window. It is nil for
// a framework the watchdog maps nothing to.
type frameworkWatchdogJSON struct {
	WindowDays   int       `json:"window_days"`
	Since        time.Time `json:"since"`
	WatchedHosts int       `json:"watched_hosts"`
}

type watchdogHostJSON struct {
	HostID       string     `json:"host_id"`
	FriendlyName string     `json:"friendly_name"`
	Hostname     *string    `json:"hostname"`
	Open         int        `json:"open"`
	Total        int        `json:"total"`
	LastSeen     *time.Time `json:"last_seen"`
}

type watchdogSignalJSON struct {
	Kind     string             `json:"kind"`
	Code     string             `json:"code"`
	Label    string             `json:"label"`
	Refs     []string           `json:"refs"` // the ids it maps to in the framework's basis
	Open     int                `json:"open"`
	Total    int                `json:"total"`
	LastSeen *time.Time         `json:"last_seen"`
	Hosts    []watchdogHostJSON `json:"hosts"`
}

type frameworkControlWatchdogDetailJSON struct {
	frameworkWatchdogJSON
	Signals []watchdogSignalJSON `json:"signals"`
}

type frameworkRuleJSON struct {
	RuleID       *string                     `json:"rule_id"`
	RuleRef      string                      `json:"rule_ref"`
	Title        string                      `json:"title"`
	Severity     *string                     `json:"severity"`
	Status       compliancemap.ControlStatus `json:"status"`
	MatchedRefs  []string                    `json:"matched_refs"`
	HostsFailing int                         `json:"hosts_failing"`
	HostsReview  int                         `json:"hosts_review"`
	HostsPassing int                         `json:"hosts_passing"`
}

type frameworkHostJSON struct {
	HostID       string                      `json:"host_id"`
	Hostname     *string                     `json:"hostname"`
	FriendlyName string                      `json:"friendly_name"`
	Status       compliancemap.ControlStatus `json:"status"`
	RulesFailing int                         `json:"rules_failing"`
	RulesReview  int                         `json:"rules_review"`
	RulesPassing int                         `json:"rules_passing"`
	LastScanAt   *time.Time                  `json:"last_scan_at"`
}

type frameworkListResponse struct {
	Index      frameworkIndexJSON     `json:"index"`
	Scope      frameworkScopeJSON     `json:"scope"`
	Disclaimer string                 `json:"disclaimer"`
	Frameworks []frameworkSummaryJSON `json:"frameworks"`
}

type frameworkDetailResponse struct {
	Index      frameworkIndexJSON     `json:"index"`
	Scope      frameworkScopeJSON     `json:"scope"`
	Disclaimer string                 `json:"disclaimer"`
	Framework  frameworkSummaryJSON   `json:"framework"`
	Families   []frameworkFamilyJSON  `json:"families"`
	Controls   []frameworkControlJSON `json:"controls"`
	Watchdog   *frameworkWatchdogJSON `json:"watchdog"`
}

type frameworkControlResponse struct {
	Index         frameworkIndexJSON   `json:"index"`
	Scope         frameworkScopeJSON   `json:"scope"`
	Disclaimer    string               `json:"disclaimer"`
	FrameworkID   string               `json:"framework_id"`
	FrameworkName string               `json:"framework_name"`
	Control       frameworkControlJSON `json:"control"`
	Rules         []frameworkRuleJSON  `json:"rules"`
	Hosts         []frameworkHostJSON  `json:"hosts"`
	// Watchdog is the security watchdog evidence for the control; nil when no
	// watchdog finding maps to it.
	Watchdog *frameworkControlWatchdogDetailJSON `json:"watchdog"`
}

// frameworkData is one profile type's latest results, classified, with the
// hosts the frameworks of that type apply to.
type frameworkData struct {
	inputs       *store.FrameworkInputs
	results      []compliancemap.HostRuleResult
	hostsInScope []string
}

// List handles GET /compliance/frameworks?host_id=.
func (h *ComplianceFrameworksHandler) List(w http.ResponseWriter, r *http.Request) {
	hostID, ok := frameworkHostParam(w, r)
	if !ok {
		return
	}
	snap, lookup := h.lookup()
	cache := map[string]*frameworkData{}
	frameworks := compliancemap.Frameworks()
	out := frameworkListResponse{
		Index:      indexJSON(snap),
		Scope:      frameworkScopeJSON{HostID: hostID},
		Disclaimer: frameworkDisclaimer,
		Frameworks: make([]frameworkSummaryJSON, 0, len(frameworks)),
	}
	for _, fw := range frameworks {
		data, ok := h.loadData(w, r, cache, fw.ProfileType, hostID)
		if !ok {
			return
		}
		fw = withDockerControls(fw, data)
		roll := compliancemap.Rollup(fw, lookup, data.results, data.hostsInScope)
		out.Frameworks = append(out.Frameworks, summaryJSON(roll))
	}
	JSON(w, http.StatusOK, out)
}

// Get handles GET /compliance/frameworks/{frameworkId}?host_id=&status=&family=.
// status and family filter the controls; the summaries always cover the whole
// framework.
func (h *ComplianceFrameworksHandler) Get(w http.ResponseWriter, r *http.Request) {
	fw, ok := frameworkParam(w, r)
	if !ok {
		return
	}
	hostID, ok := frameworkHostParam(w, r)
	if !ok {
		return
	}
	status := compliancemap.ControlStatus(strings.TrimSpace(r.URL.Query().Get("status")))
	if status != "" && !validControlStatus(status) {
		Error(w, http.StatusBadRequest, "Invalid status")
		return
	}
	family := strings.TrimSpace(r.URL.Query().Get("family"))

	snap, lookup := h.lookup()
	data, ok := h.loadData(w, r, map[string]*frameworkData{}, fw.ProfileType, hostID)
	if !ok {
		return
	}
	fw = withDockerControls(fw, data)
	roll := compliancemap.Rollup(fw, lookup, data.results, data.hostsInScope)

	out := frameworkDetailResponse{
		Index:      indexJSON(snap),
		Scope:      frameworkScopeJSON{HostID: hostID},
		Disclaimer: frameworkDisclaimer,
		Framework:  summaryJSON(roll),
		Families:   make([]frameworkFamilyJSON, 0, len(roll.Families)),
		Controls:   make([]frameworkControlJSON, 0, len(roll.Controls)),
	}
	for _, f := range roll.Families {
		out.Families = append(out.Families, frameworkFamilyJSON{ID: f.ID, Name: f.Name, Summary: f.Summary})
	}
	ev, ok := h.loadWatchdog(w, r, fw, hostID)
	if !ok {
		return
	}
	if ev != nil {
		out.Watchdog = watchdogWindowJSON(ev)
	}
	for _, c := range roll.Controls {
		if status != "" && c.Status != status {
			continue
		}
		if family != "" && !strings.EqualFold(c.Control.Family, family) {
			continue
		}
		cj := controlJSON(c)
		if ev != nil {
			cj.Watchdog = controlWatchdogSummary(fw, c.Control, ev)
		}
		out.Controls = append(out.Controls, cj)
	}
	JSON(w, http.StatusOK, out)
}

// GetControl handles GET /compliance/frameworks/{frameworkId}/controls/{controlId}?host_id=.
// The control id is path-unescaped, so "AC-2%281%29" resolves to AC-2(1).
func (h *ComplianceFrameworksHandler) GetControl(w http.ResponseWriter, r *http.Request) {
	fw, ok := frameworkParam(w, r)
	if !ok {
		return
	}
	controlID, err := url.PathUnescape(chi.URLParam(r, "controlId"))
	if err != nil || strings.TrimSpace(controlID) == "" {
		Error(w, http.StatusBadRequest, "Invalid control id")
		return
	}
	hostID, ok := frameworkHostParam(w, r)
	if !ok {
		return
	}

	snap, lookup := h.lookup()
	data, ok := h.loadData(w, r, map[string]*frameworkData{}, fw.ProfileType, hostID)
	if !ok {
		return
	}
	fw = withDockerControls(fw, data)
	c, found := compliancemap.FindControl(fw, controlID)
	if !found {
		Error(w, http.StatusNotFound, "Control not found")
		return
	}
	d := compliancemap.DetailControl(fw, lookup, c, data.results, data.hostsInScope)

	out := frameworkControlResponse{
		Index:         indexJSON(snap),
		Scope:         frameworkScopeJSON{HostID: hostID},
		Disclaimer:    frameworkDisclaimer,
		FrameworkID:   fw.ID,
		FrameworkName: fw.Name,
		Control:       controlJSON(d.ControlRollup),
		Rules:         make([]frameworkRuleJSON, 0, len(d.Rules)),
		Hosts:         make([]frameworkHostJSON, 0, len(d.Hosts)),
	}

	// Each mapped rule takes its id, title and severity from a stored result
	// row, preferring the worst one so the link opens the rule that is failing.
	type rowInfo struct {
		id, title string
		severity  *string
		class     compliancemap.ResultClass
	}
	rows := map[string]rowInfo{}
	for _, row := range data.inputs.Results {
		ref := compliancemap.CanonicalRuleRef(lookup, row.RuleRef)
		cl := compliancemap.Classify(row.ProfileType, row.Status)
		if have, seen := rows[ref]; seen && have.class >= cl {
			continue
		}
		rows[ref] = rowInfo{id: row.RuleID, title: row.Title, severity: row.Severity, class: cl}
	}
	for _, rd := range d.Rules {
		rj := frameworkRuleJSON{
			RuleRef:      rd.RuleRef,
			Title:        rd.RuleRef,
			Status:       rd.Status,
			MatchedRefs:  nonNil(rd.MatchedRefs),
			HostsFailing: rd.HostsFailing,
			HostsReview:  rd.HostsReview,
			HostsPassing: rd.HostsPassing,
		}
		if ri, ok := rows[rd.RuleRef]; ok {
			id := ri.id
			rj.RuleID = &id
			rj.Severity = ri.severity
			if ri.title != "" {
				rj.Title = ri.title
			}
		} else if lookup != nil {
			if info, ok := lookup.Rule(rd.RuleRef); ok && info.Title != "" {
				rj.Title = info.Title
			}
		}
		out.Rules = append(out.Rules, rj)
	}

	ev, ok := h.loadWatchdog(w, r, fw, hostID)
	if !ok {
		return
	}
	if ev != nil {
		out.Control.Watchdog = controlWatchdogSummary(fw, c, ev)
		out.Watchdog = controlWatchdogDetail(fw, c, ev)
	}

	hosts := make(map[string]store.FrameworkHostRow, len(data.inputs.Hosts))
	for _, hr := range data.inputs.Hosts {
		hosts[hr.HostID] = hr
	}
	for _, hd := range d.Hosts {
		hj := frameworkHostJSON{
			HostID:       hd.HostID,
			Status:       hd.Status,
			RulesFailing: hd.RulesFailing,
			RulesReview:  hd.RulesReview,
			RulesPassing: hd.RulesPassing,
		}
		if hr, ok := hosts[hd.HostID]; ok {
			hj.Hostname = hr.Hostname
			hj.FriendlyName = hr.FriendlyName
			hj.LastScanAt = hr.LastScanAt
		}
		out.Hosts = append(out.Hosts, hj)
	}
	JSON(w, http.StatusOK, out)
}

// lookup returns the index state and the lookup to roll up against: nil until
// the index is ready, so an unready index yields "no automated check" and no
// unmapped rules rather than misleading numbers.
func (h *ComplianceFrameworksHandler) lookup() (compliancemap.IndexSnapshot, compliancemap.RuleLookup) {
	if h.index == nil {
		return compliancemap.IndexSnapshot{Status: compliancemap.IndexUnavailable}, nil
	}
	snap := h.index.Snapshot()
	if snap.Status != compliancemap.IndexReady {
		return snap, nil
	}
	return snap, h.index
}

// loadData fetches and classifies one profile type's inputs, once per request.
// It writes the error response and returns false on failure, or when a
// requested host does not exist.
func (h *ComplianceFrameworksHandler) loadData(w http.ResponseWriter, r *http.Request, cache map[string]*frameworkData, profileType string, hostID *string) (*frameworkData, bool) {
	if d, ok := cache[profileType]; ok {
		return d, true
	}
	in, err := h.inputs.LoadFrameworkInputs(r.Context(), profileType, hostID)
	if err != nil {
		slog.Error("compliance frameworks: load inputs failed", "error", err, "profile_type", profileType)
		Error(w, http.StatusInternalServerError, "Failed to fetch compliance frameworks")
		return nil, false
	}
	if hostID != nil && len(in.Hosts) == 0 {
		Error(w, http.StatusNotFound, "Host not found")
		return nil, false
	}
	d := &frameworkData{inputs: in, results: make([]compliancemap.HostRuleResult, 0, len(in.Results))}
	for _, row := range in.Results {
		d.results = append(d.results, compliancemap.HostRuleResult{
			HostID:  row.HostID,
			RuleRef: row.RuleRef,
			Class:   compliancemap.Classify(row.ProfileType, row.Status),
		})
	}
	for _, hr := range in.Hosts {
		if hr.InScope {
			d.hostsInScope = append(d.hostsInScope, hr.HostID)
		}
	}
	cache[profileType] = d
	return d, true
}

// loadWatchdog fetches the watchdog evidence for a framework the watchdog maps
// to. It returns nil for one it maps nothing to (cis_docker). It writes the
// error response and returns false on failure.
func (h *ComplianceFrameworksHandler) loadWatchdog(w http.ResponseWriter, r *http.Request, fw compliancemap.Framework, hostID *string) (*store.WatchdogEvidence, bool) {
	if fw.Basis == "" {
		return nil, true
	}
	ev, err := h.inputs.LoadWatchdogEvidence(r.Context(), hostID, time.Now().Add(-watchdogWindow))
	if err != nil {
		slog.Error("compliance frameworks: load watchdog evidence failed", "error", err, "framework", fw.ID)
		Error(w, http.StatusInternalServerError, "Failed to fetch compliance frameworks")
		return nil, false
	}
	return ev, true
}

func watchdogWindowJSON(ev *store.WatchdogEvidence) *frameworkWatchdogJSON {
	return &frameworkWatchdogJSON{
		WindowDays: int(watchdogWindow / (24 * time.Hour)), Since: ev.Since.UTC(), WatchedHosts: ev.WatchedHosts,
	}
}

func controlWatchdogSummary(fw compliancemap.Framework, c compliancemap.Control, ev *store.WatchdogEvidence) *frameworkControlWatchdogJSON {
	sigs := compliancemap.WatchdogSignalsFor(fw, c)
	if len(sigs) == 0 {
		return nil
	}
	out := &frameworkControlWatchdogJSON{Signals: len(sigs)}
	for _, s := range sigs {
		e := ev.Signals[store.WatchdogKey(s.Kind, s.Code)]
		out.Open += e.Open
		out.Total += e.Total
	}
	return out
}

func controlWatchdogDetail(fw compliancemap.Framework, c compliancemap.Control, ev *store.WatchdogEvidence) *frameworkControlWatchdogDetailJSON {
	sigs := compliancemap.WatchdogSignalsFor(fw, c)
	if len(sigs) == 0 {
		return nil
	}
	out := &frameworkControlWatchdogDetailJSON{frameworkWatchdogJSON: *watchdogWindowJSON(ev), Signals: make([]watchdogSignalJSON, 0, len(sigs))}
	for _, s := range sigs {
		e := ev.Signals[store.WatchdogKey(s.Kind, s.Code)]
		sj := watchdogSignalJSON{
			Kind: s.Kind, Code: s.Code, Label: s.Label, Open: e.Open, Total: e.Total, LastSeen: e.LastSeen,
			Hosts: make([]watchdogHostJSON, 0, len(e.Hosts)),
		}
		for _, ref := range s.Refs[fw.Basis] {
			if slices.Contains(c.RefIDs, ref) {
				sj.Refs = append(sj.Refs, ref)
			}
		}
		for _, hh := range e.Hosts {
			sj.Hosts = append(sj.Hosts, watchdogHostJSON{
				HostID: hh.HostID, FriendlyName: hh.FriendlyName, Hostname: hh.Hostname,
				Open: hh.Open, Total: hh.Total, LastSeen: hh.LastSeen,
			})
		}
		out.Signals = append(out.Signals, sj)
	}
	return out
}

// withDockerControls gives cis_docker its controls: the checks Docker Bench
// reported a verdict for. Other frameworks are returned unchanged.
func withDockerControls(fw compliancemap.Framework, data *frameworkData) compliancemap.Framework {
	if fw.ID != compliancemap.FrameworkCISDocker {
		return fw
	}
	rules := make([]compliancemap.DockerRule, 0, len(data.inputs.Results))
	for _, row := range data.inputs.Results {
		dr := compliancemap.DockerRule{RuleRef: row.RuleRef, Title: row.Title}
		if row.Section != nil {
			dr.Section = *row.Section
		}
		rules = append(rules, dr)
	}
	fw.Controls = compliancemap.DockerControls(rules)
	return fw
}

func frameworkParam(w http.ResponseWriter, r *http.Request) (compliancemap.Framework, bool) {
	fw, ok := compliancemap.FrameworkByID(chi.URLParam(r, "frameworkId"))
	if !ok {
		Error(w, http.StatusNotFound, "Framework not found")
	}
	return fw, ok
}

func frameworkHostParam(w http.ResponseWriter, r *http.Request) (*string, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get("host_id"))
	if raw == "" {
		return nil, true
	}
	if !isValidUUID(raw) {
		Error(w, http.StatusBadRequest, "Invalid host_id")
		return nil, false
	}
	return &raw, true
}

func validControlStatus(s compliancemap.ControlStatus) bool {
	switch s {
	case compliancemap.StatusFailing, compliancemap.StatusReview, compliancemap.StatusPassing,
		compliancemap.StatusNotAssessed, compliancemap.StatusNoAutomatedCheck:
		return true
	}
	return false
}

func indexJSON(s compliancemap.IndexSnapshot) frameworkIndexJSON {
	out := frameworkIndexJSON{Status: s.Status, RulesIndexed: s.RulesIndexed, BuiltAt: s.BuiltAt}
	if s.SSGVersion != "" {
		v := s.SSGVersion
		out.SSGVersion = &v
	}
	return out
}

func summaryJSON(r compliancemap.FrameworkRollup) frameworkSummaryJSON {
	return frameworkSummaryJSON{
		ID:                   r.Framework.ID,
		Name:                 r.Framework.Name,
		Source:               r.Framework.Source,
		Description:          r.Framework.Description,
		Basis:                r.Framework.Basis,
		ProfileType:          r.Framework.ProfileType,
		ControlsTotal:        r.ControlsTotal,
		Summary:              r.Summary,
		AutomatedCoveragePct: r.AutomatedCoveragePct,
		HostsInScope:         r.HostsInScope,
		HostsAssessed:        r.HostsAssessed,
		UnmappedRules:        r.UnmappedRules,
	}
}

func controlJSON(c compliancemap.ControlRollup) frameworkControlJSON {
	out := frameworkControlJSON{
		ID:               c.Control.ID,
		RefIDs:           nonNil(c.Control.RefIDs),
		Title:            c.Control.Title,
		Family:           c.Control.Family,
		FamilyName:       c.Control.FamilyName,
		Status:           c.Status,
		RulesMapped:      c.RulesMapped,
		RulesWithResults: c.RulesWithResults,
		HostsFailing:     c.HostsFailing,
		HostsReview:      c.HostsReview,
		HostsPassing:     c.HostsPassing,
		HostsAssessed:    c.HostsAssessed,
		HostsInScope:     c.HostsInScope,
	}
	if c.PartialHostCoverage {
		out.HostCoverage = "partial"
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
