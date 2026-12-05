package queue

import "testing"

func TestDedupKey(t *testing.T) {
	tests := []struct {
		name      string
		eventType string
		meta      map[string]interface{}
		wantField string
		wantValue string
		wantOK    bool
	}{
		{"host_down by host", "host_down", map[string]interface{}{"host_id": "h1"}, "host_id", "h1", true},
		{"host_down without host", "host_down", map[string]interface{}{"condition_key": "x"}, "host_id", "", false},
		{"agent update by version", "agent_update", map[string]interface{}{"latest_version": "2.1.11"}, "latest_version", "2.1.11", true},
		{"threshold by host", "host_pending_updates_exceeded", map[string]interface{}{"host_id": "h1"}, "host_id", "h1", true},
		{"container by id", "container_stopped", map[string]interface{}{"container_id": "c1", "host_id": "h1"}, "container_id", "c1", true},
		{"new type with condition_key", "security_new_listener", map[string]interface{}{"condition_key": "h1:tcp:8080", "host_id": "h1"}, "condition_key", "h1:tcp:8080", true},
		{"new type without condition_key is never deduped", "patch_run_failed", map[string]interface{}{"host_id": "h1"}, "condition_key", "", false},
		{"nil metadata", "security_brute_force", nil, "condition_key", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, v, ok := dedupKey(tt.eventType, tt.meta)
			if f != tt.wantField || v != tt.wantValue || ok != tt.wantOK {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, %v)", f, v, ok, tt.wantField, tt.wantValue, tt.wantOK)
			}
		})
	}
}

func TestMatchesActiveAlert(t *testing.T) {
	active := [][]byte{
		nil,
		[]byte(`not json`),
		[]byte(`{"host_id":"h1","condition_key":"h1:tcp:22"}`),
		[]byte(`{"host_id":"h2","condition_key":"h2:tcp:8080"}`),
	}
	tests := []struct {
		name  string
		field string
		value string
		want  bool
	}{
		{"same condition key", "condition_key", "h1:tcp:22", true},
		{"different condition key on same host", "condition_key", "h1:tcp:8080", false},
		{"host match", "host_id", "h2", true},
		{"no match", "host_id", "h3", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchesActiveAlert(tt.field, tt.value, active); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	if matchesActiveAlert("host_id", "h1", nil) {
		t.Fatal("empty active list must not match")
	}
}
