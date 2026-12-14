//go:build windows

package security

import (
	"context"
	"strings"
	"testing"
)

// These run on the Windows CI runner against the real system.

func TestWindowsListeners(t *testing.T) {
	r := NewHost("").Collect(context.Background(), Listeners, Env{})
	if r.Status != StatusOK || !r.Hashed {
		t.Fatalf("%s %q", r.Status, r.Reason)
	}
	ls := r.Data.([]Listener)
	if len(ls) == 0 {
		t.Fatal("no listeners on a Windows host")
	}
	for _, l := range ls {
		if (l.Proto != "tcp" && l.Proto != "udp") || l.Port <= 0 || l.Port > 65535 || l.Addr == "" {
			t.Fatalf("bad listener %+v", l)
		}
	}
}

func TestWindowsConfigsAndProcesses(t *testing.T) {
	h := NewHost("")
	r := h.Collect(context.Background(), Configs, Env{})
	if r.Status != StatusOK {
		t.Fatalf("configs: %s %q", r.Status, r.Reason)
	}
	cs := r.Data.([]Config)
	if len(cs) != 1 || !strings.HasSuffix(strings.ToLower(cs[0].Path), "/system32/drivers/etc/hosts") || cs[0].Path[1] != ':' || len(cs[0].SHA256) != 64 {
		t.Fatalf("configs %+v", cs)
	}
	r = h.Collect(context.Background(), Processes, Env{})
	if r.Status != StatusOK {
		t.Fatalf("processes: %s %q", r.Status, r.Reason)
	}
	ps := r.Data.(*ProcessStats)
	if ps.Total < 10 || ps.Zombies != 0 {
		t.Fatalf("processes %+v", ps)
	}
	checkLiveProcList(t, ps, nil, false)
	salted := h.Collect(context.Background(), Processes, Env{Salt: []byte("s")}).Data.(*ProcessStats)
	checkLiveProcList(t, salted, []byte("s"), false)
	for _, e := range salted.List {
		if strings.Contains(e.Exe, `\`) {
			t.Errorf("backslashes in exe %q", e.Exe)
		}
	}
	for _, hf := range ps.HighFD {
		if hf.FDs < windowsHandleFloor {
			t.Fatalf("reported below the floor: %+v", hf)
		}
	}
	s := h.System()
	if s == nil || s.Kernel == "" || s.UptimeS <= 0 || s.MemUsedPct <= 0 || s.Load1 != 0 {
		t.Fatalf("system %+v", s)
	}
}
