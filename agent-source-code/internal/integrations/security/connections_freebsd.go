//go:build freebsd

package security

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// sockstatBin lists sockets; it is part of the FreeBSD base system.
const sockstatBin = "/usr/bin/sockstat"

// connections reports established TCP connections with the program that
// holds each one, from sockstat. Other users' sockets are attributed only
// when the agent runs as root.
func (h *procHost) connections(ctx context.Context, env Env) Result {
	cs, err := collectConnections(ctx, env)
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	return Result{Status: StatusOK, Data: cs, Hashed: true}
}

func collectConnections(ctx context.Context, env Env) (*ConnectionStats, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// -s adds the TCP state column (FreeBSD 12 and later). Older sockstat
	// rejects it; the parser then treats every socket with a foreign port
	// as connected.
	out, err := sockstat(ctx, "-46", "-c", "-l", "-s", "-P", "tcp")
	if err != nil && ctx.Err() == nil {
		out, err = sockstat(ctx, "-46", "-c", "-l", "-P", "tcp")
	}
	if err != nil {
		return nil, err
	}
	socks, err := parseSockstatConns(bytes.NewReader(out))
	if err != nil {
		return nil, fmt.Errorf("read sockstat output: %w", err)
	}
	listening := map[int]bool{}
	exes := map[int]string{}
	rows := make([]connRow, 0, len(socks))
	for _, s := range socks {
		if s.listen {
			listening[s.row.LPort] = true
			continue
		}
		r := s.row
		if s.pid > 0 {
			exe, ok := exes[s.pid]
			if !ok {
				if p := exePath(int32(s.pid)); p != "" {
					exe = aliasHome(p, env.Salt)
				}
				exes[s.pid] = exe
			}
			r.Exe = exe
		}
		rows = append(rows, r)
	}
	return buildConnections(rows, listening), nil
}

func sockstat(ctx context.Context, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, sockstatBin, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("sockstat: %w %s", err, cleanString(strings.TrimSpace(stderr.String())))
	}
	return out, nil
}
