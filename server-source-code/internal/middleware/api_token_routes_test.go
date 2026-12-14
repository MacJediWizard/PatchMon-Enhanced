package middleware

import (
	"strings"
	"testing"
)

// The mobile apps hold user API tokens, so every route they call must be on
// the allowlist (the router test checks each entry is a real, gated route).
func TestApiTokenAllowsMobileRoutes(t *testing.T) {
	for _, r := range []string{
		"POST /hosts/{hostId}/security/baseline",
		"GET /security/ai-overview",
		"GET /security/ai-reviews",
		"POST /security/ai-reviews/{id}/dismiss",
		"GET /compliance/frameworks",
		"GET /compliance/frameworks/{frameworkId}",
		"GET /compliance/frameworks/{frameworkId}/controls/{controlId}",
		"GET /alerts",
		"GET /hosts/{hostId}/security/extra-paths",
		"GET /hosts/{hostId}/security/files",
		"GET /hosts/{hostId}/security/listeners",
		"GET /hosts/{hostId}/security/processes",
		"GET /hosts/{hostId}/security/audit-timeline",
		"POST /hosts/{hostId}/security/events/{eventId}/stop-expecting",
	} {
		method, pattern, _ := strings.Cut(r, " ")
		if !ApiTokenRouteAllowed(method, pattern) {
			t.Errorf("%s is not allowed for API tokens", r)
		}
	}
}

// Routes that spend money, send data to an AI provider or change a host's
// security setup stay closed to tokens.
func TestApiTokenStillRefusesSensitiveRoutes(t *testing.T) {
	for _, r := range []string{
		"POST /security/ai-brief",
		"GET /ai/status",
		"GET /ai/runs",
		"POST /ai/assist",
		"POST /hosts/{hostId}/security/audit-rules/install",
		"PUT /hosts/{hostId}/security",
		"PUT /hosts/{hostId}/security/extra-paths",
		"GET /settings/security/extra-paths",
		"PUT /settings/security/extra-paths",
		"GET /settings/security/tuning",
		"PUT /settings/security/tuning",
		"GET /settings/ai/command-policy",
		"PUT /settings/ai/command-policy",
		// A read route must not open its write methods.
		"POST /compliance/frameworks",
		"DELETE /security/ai-reviews/{id}/dismiss",
	} {
		method, pattern, _ := strings.Cut(r, " ")
		if ApiTokenRouteAllowed(method, pattern) {
			t.Errorf("%s is allowed for API tokens", r)
		}
	}
	for _, r := range ApiTokenRouteList() {
		if strings.Contains(r, " /ai/") {
			t.Errorf("allowlist entry %q opens /ai/*", r)
		}
	}
}

func TestAPITokenAllowsAskCatalogueAndRun(t *testing.T) {
	for _, r := range [][2]string{{"GET", "/security/ask/catalogue"}, {"POST", "/security/ask/run"}} {
		if !ApiTokenRouteAllowed(r[0], r[1]) {
			t.Errorf("%s %s is not allowed for API tokens", r[0], r[1])
		}
	}
}

func TestAPITokenBlocksAskInterpret(t *testing.T) {
	if ApiTokenRouteAllowed("POST", "/security/ask/interpret") {
		t.Fatal("interpret is allowed for API tokens")
	}
	if ApiTokenRouteAllowed("GET", "/security/ask/run") {
		t.Fatal("GET run is allowed for API tokens")
	}
}
