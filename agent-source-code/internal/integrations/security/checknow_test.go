package security

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"patchmon-agent/pkg/models"
)

// countingServer counts config fetches, one per tick, and is safe to read
// while Run is going.
type countingServer struct{ ticks atomic.Int32 }

func (s *countingServer) Config(context.Context) (*models.SecurityConfig, error) {
	s.ticks.Add(1)
	return &models.SecurityConfig{}, nil // no collectors: the tick sends nothing
}

func (s *countingServer) Send(context.Context, *models.SecurityReport) (*models.SecurityReportResponse, error) {
	return &models.SecurityReportResponse{Accepted: true}, nil
}

func waitTicks(t *testing.T, s *countingServer, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for s.ticks.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("ticks = %d, want %d", s.ticks.Load(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRequestNowRunsAheadOfScheduleAndIsRateLimited(t *testing.T) {
	var offset atomic.Int64
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s := &countingServer{}
	r := NewRunner(baseHost(), s, func() bool { return true }, quietLogger())
	r.now = func() time.Time { return base.Add(time.Duration(offset.Load())) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx, time.Hour) // the scheduled tick never comes in this test

	if !r.RequestNow() {
		t.Fatal("first request refused")
	}
	waitTicks(t, s, 1)

	// Under 30 seconds after the last check: dropped.
	offset.Store(int64(10 * time.Second))
	if r.RequestNow() {
		t.Error("request 10s after a check was accepted")
	}

	// Past the gap: runs again.
	offset.Store(int64(31 * time.Second))
	if !r.RequestNow() {
		t.Fatal("request 31s after a check refused")
	}
	waitTicks(t, s, 2)
	time.Sleep(20 * time.Millisecond)
	if got := s.ticks.Load(); got != 2 {
		t.Errorf("ticks = %d after two requests, want 2", got)
	}
}

func TestRequestNowNeverBlocks(t *testing.T) {
	r := NewRunner(baseHost(), &countingServer{}, func() bool { return true }, quietLogger())
	// Nothing reads the trigger: repeated requests merge instead of blocking.
	done := make(chan struct{})
	go func() {
		for range 5 {
			r.RequestNow()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("RequestNow blocked")
	}
}
