package commands

import "testing"

func TestComplianceStatusSummary(t *testing.T) {
	tests := []struct {
		name        string
		components  map[string]string
		wantStatus  string
		wantMessage string
	}{
		{
			name:        "all ready",
			components:  map[string]string{"openscap": "ready", "docker-bench": "unavailable", "oscap-docker": "unavailable"},
			wantStatus:  "ready",
			wantMessage: "Compliance tools ready",
		},
		{
			name:        "openscap missing, docker off",
			components:  map[string]string{"openscap": "failed", "docker-bench": "unavailable", "oscap-docker": "unavailable"},
			wantStatus:  "error",
			wantMessage: "Not installed or not working: openscap",
		},
		{
			name:        "openscap missing, docker bench ready",
			components:  map[string]string{"openscap": "failed", "docker-bench": "ready", "oscap-docker": "failed"},
			wantStatus:  "partial",
			wantMessage: "Not installed or not working: openscap, oscap-docker",
		},
		{
			name:        "only docker bench missing",
			components:  map[string]string{"openscap": "ready", "docker-bench": "failed", "oscap-docker": "ready"},
			wantStatus:  "partial",
			wantMessage: "Not installed or not working: docker-bench",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, message := complianceStatusSummary(tt.components)
			if status != tt.wantStatus || message != tt.wantMessage {
				t.Fatalf("got (%q, %q), want (%q, %q)", status, message, tt.wantStatus, tt.wantMessage)
			}
			for range 20 { // map order must not change the message
				if _, m := complianceStatusSummary(tt.components); m != message {
					t.Fatalf("message not stable: %q vs %q", m, message)
				}
			}
		})
	}
}
