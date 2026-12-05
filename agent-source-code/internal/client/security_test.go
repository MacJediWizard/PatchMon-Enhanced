package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"patchmon-agent/pkg/models"
)

func TestSendSecurityReport(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		wantErr error
		wantAny bool // any error
	}{
		{name: "ok", status: http.StatusOK, body: `{"accepted":true,"accepted_hashes":{"listeners":"abc"},"snapshot_required":false,"next_interval_s":300,"expected_salt_id":"s1","risk_score":12,"posture":"LEARNING"}`},
		{name: "disabled", status: http.StatusConflict, body: `{"error":"security monitoring is disabled"}`, wantErr: ErrSecurityDisabled},
		{name: "invalid", status: http.StatusBadRequest, body: `{"error":"bad"}`, wantAny: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got models.SecurityReport
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/hosts/security/report" {
					t.Errorf("request %s %s", r.Method, r.URL.Path)
				}
				if r.Header.Get("X-API-ID") != "test-api-id" || r.Header.Get("X-API-KEY") != "test-api-key" {
					t.Error("credentials headers missing")
				}
				if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
					t.Errorf("decode: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			resp, err := newTestClient(t, srv.URL).SendSecurityReport(context.Background(), &models.SecurityReport{
				Schema: 1, SaltID: "s1",
				Collectors: map[string]models.SecurityCollectorResult{"listeners": {Status: "ok", Hash: "abc"}},
			})
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err %v, want %v", err, tc.wantErr)
				}
				return
			case tc.wantAny:
				if err == nil || errors.Is(err, ErrSecurityDisabled) {
					t.Fatalf("err %v", err)
				}
				return
			case err != nil:
				t.Fatal(err)
			}
			if got.Schema != 1 || got.Collectors["listeners"].Hash != "abc" {
				t.Errorf("server received %+v", got)
			}
			if !resp.Accepted || resp.AcceptedHashes["listeners"] != "abc" || resp.NextIntervalS != 300 || resp.RiskScore != 12 || resp.Posture != "LEARNING" {
				t.Errorf("response %+v", resp)
			}
		})
	}
}

func TestIntegrationStatusSecurityConfig(t *testing.T) {
	for _, tc := range []struct {
		body string
		want *models.SecurityConfig
	}{
		{`{"success":true,"integrations":{},"security_config":{"collectors":["listeners"],"salt":"c2FsdA==","salt_id":"s1","interval_s":300}}`,
			&models.SecurityConfig{Collectors: []string{"listeners"}, Salt: "c2FsdA==", SaltID: "s1", IntervalS: 300}},
		{`{"success":true,"integrations":{},"security_config":null}`, nil},
		{`{"success":true,"integrations":{}}`, nil}, // older server
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(tc.body))
		}))
		resp, err := newTestClient(t, srv.URL).GetIntegrationStatus(context.Background())
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case tc.want == nil && resp.SecurityConfig != nil:
			t.Errorf("%s: got %+v, want nil", tc.body, resp.SecurityConfig)
		case tc.want != nil && (resp.SecurityConfig == nil || resp.SecurityConfig.SaltID != tc.want.SaltID ||
			resp.SecurityConfig.IntervalS != tc.want.IntervalS || len(resp.SecurityConfig.Collectors) != 1):
			t.Errorf("%s: got %+v", tc.body, resp.SecurityConfig)
		}
	}
}
