package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// Process list limits. maxSecurityProcList matches the agent's maxProcList,
// and the name and path caps its maxProcComm and maxProcExe.
const (
	maxSecurityProcList = 300
	maxSecurityProcComm = 256
	maxSecurityProcExe  = 1024
	// maxSecurityProcRSSMB is 16 TiB; a larger size is shown as this.
	maxSecurityProcRSSMB = 1 << 24
)

// Why a host has no process list to show.
const (
	procListReasonNoReport = "no security report has arrived from this host yet"
	procListReasonOff      = "the processes check is turned off or not working on this host"
	// procListReasonUpdate is the reason every check an older agent lacks
	// shows (securityLateCollectors), which the Security tab recognises.
	procListReasonUpdate = "update the PatchMon agent to use this check"
)

// procStateRe is a one-letter run state as ps shows it; empty on Windows.
var procStateRe = regexp.MustCompile(`^[RSDZTtIXWLPKwi]?$`)

// secProcEntry is one process of the processes check's list. Its numbers are
// int64 so an out-of-range value is dropped rather than failing the decode,
// which would reject the whole report.
type secProcEntry struct {
	PID     int64  `json:"pid"`
	PPID    int64  `json:"ppid"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	User    string `json:"user"`
	RSSMB   int64  `json:"rss_mb"`
	Threads int64  `json:"threads"`
	FDs     int64  `json:"fds"`
	AgeS    int64  `json:"age_s"`
	State   string `json:"state"`
}

// SecurityProcessListView is the process list stored in the latest detail.
// It is not copied into the overview or the history snapshots.
type SecurityProcessListView struct {
	// Total is every process on the host, listed or not.
	Total int `json:"total"`
	// Truncated is set when the agent left processes out of the list.
	Truncated bool `json:"truncated"`
	// Dropped counts entries the server could not accept.
	Dropped   int                     `json:"dropped"`
	Processes []SecurityProcEntryView `json:"processes"`
}

// SecurityProcEntryView is one listed process. User is a HashUser code and
// Exe has home folders aliased; there are no command lines. PPID is 0 for a
// process with no parent in view. FDs is the handle count on Windows.
type SecurityProcEntryView struct {
	PID     int64  `json:"pid"`
	PPID    int64  `json:"ppid"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe,omitempty"`
	User    string `json:"user,omitempty"`
	RSSMB   int64  `json:"rss_mb"`
	Threads int64  `json:"threads"`
	FDs     int64  `json:"fds"`
	AgeS    int64  `json:"age_s"`
	State   string `json:"state,omitempty"`
}

// validateProcList checks the process list. A list longer than the agent's
// cap rejects the report; any other bad entry is dropped and counted, since
// a rejected report stops every check on the host. A name over the cap is
// cut and a path over the cap left out.
func validateProcList(list []secProcEntry) (out []SecurityProcEntryView, dropped int, err error) {
	if len(list) > maxSecurityProcList {
		return nil, 0, invalidf("collector processes: too many list entries")
	}
	out = make([]SecurityProcEntryView, 0, len(list))
	seen := make(map[int64]bool, len(list))
	for _, e := range list {
		if !validProcEntry(e) || seen[e.PID] {
			dropped++
			continue
		}
		seen[e.PID] = true
		v := SecurityProcEntryView{
			PID: e.PID, PPID: e.PPID, Comm: e.Comm, Exe: e.Exe, User: e.User,
			RSSMB: min(e.RSSMB, maxSecurityProcRSSMB), Threads: e.Threads, FDs: e.FDs, AgeS: e.AgeS, State: e.State,
		}
		if len(v.Comm) > maxSecurityProcComm {
			v.Comm = strings.ToValidUTF8(v.Comm[:maxSecurityProcComm], "")
		}
		if len(v.Exe) > maxSecurityProcExe {
			v.Exe = ""
		}
		out = append(out, v)
	}
	return out, dropped, nil
}

func validProcEntry(e secProcEntry) bool {
	switch {
	case e.PID <= 0 || e.PID > math.MaxInt32 || e.PPID < 0 || e.PPID > math.MaxInt32:
		return false
	case e.RSSMB < 0 || e.Threads < 0 || e.FDs < 0 || e.AgeS < 0:
		return false
	case checkStr("list comm", e.Comm) != nil:
		return false
	case e.Exe != "" && checkPath("list exe", e.Exe) != nil:
		return false
	case e.User != "" && !isHashedUser(e.User):
		return false
	}
	return procStateRe.MatchString(e.State)
}

// processListView is the stored list of a processes result, or nil when the
// agent sent none (an older agent), so a report without one clears the last.
func processListView(p *secProcessData) (*SecurityProcessListView, error) {
	if p.List == nil {
		return nil, nil
	}
	list, dropped, err := validateProcList(p.List)
	if err != nil {
		return nil, err
	}
	return &SecurityProcessListView{Total: max(p.Total, 0), Truncated: p.ListTruncated, Dropped: dropped, Processes: list}, nil
}

// SecurityProcessesListResponse is the process explorer's data. When
// Available is false, Reason says why in plain words and Processes is empty.
type SecurityProcessesListResponse struct {
	CollectedAt *time.Time              `json:"collected_at"`
	Available   bool                    `json:"available"`
	Reason      string                  `json:"reason,omitempty"`
	Total       int                     `json:"total"`
	Truncated   bool                    `json:"truncated"`
	Dropped     int                     `json:"dropped"`
	Processes   []SecurityProcEntryView `json:"processes"`
}

// ProcessList returns the latest report's process list.
func (s *SecurityStore) ProcessList(ctx context.Context, hostID string) (*SecurityProcessesListResponse, error) {
	q := s.db.DB(ctx).Queries
	out := &SecurityProcessesListResponse{Processes: []SecurityProcEntryView{}}
	rep, err := q.GetLatestHostSecurityReport(ctx, hostID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		out.Reason = procListReasonNoReport
		return out, nil
	case err != nil:
		return nil, err
	}
	at := rep.CollectedAt.Time
	out.CollectedAt = &at
	view, err := reportView(rep)
	if err != nil {
		return nil, err
	}
	if view.Checks[CollectorProcesses].Status != security.CollectorOK {
		out.Reason = procListReasonOff
		return out, nil
	}
	var detail SecurityLatestDetail
	switch st, err := q.GetHostSecurityState(ctx, hostID); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		if err := unmarshalIfSet(st.LatestDetail, &detail); err != nil {
			return nil, fmt.Errorf("latest detail: %w", err)
		}
	}
	if detail.ProcessList == nil {
		out.Reason = procListReasonUpdate
		return out, nil
	}
	l := detail.ProcessList
	out.Available, out.Total, out.Truncated, out.Dropped = true, l.Total, l.Truncated, l.Dropped
	if l.Processes != nil {
		out.Processes = l.Processes
	}
	return out, nil
}
