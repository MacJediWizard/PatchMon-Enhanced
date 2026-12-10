package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func pushToken(i int) string {
	return fmt.Sprintf("%064x", i+1)
}

func registerBody(device, platform, env, bundle string) string {
	b, _ := json.Marshal(map[string]string{"device_token": device, "platform": platform, "apns_environment": env, "bundle_id": bundle, "name": "Will's iPhone"})
	return string(b)
}

func TestMobileDeviceLifecycle(t *testing.T) {
	e := newApiTokenEnv(t)
	ctx := context.Background()
	admin := e.user("superadmin")
	as := e.login(admin)

	rec := e.do("POST", "/api-tokens", as, `{"name":"iPhone","scopes":["can_view_hosts"]}`)
	e.want(rec, 201, "")
	var created struct {
		ID, Token string
		ConnectQR string `json:"connect_qr"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	pngData, ok := strings.CutPrefix(created.ConnectQR, "data:image/png;base64,")
	if !ok {
		t.Fatalf("connect_qr = %.40q, want a PNG data URL", created.ConnectQR)
	}
	raw, err := base64.StdEncoding.DecodeString(pngData)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
		t.Fatalf("connect_qr is not a PNG: %v", err)
	}
	if strings.Contains(e.do("GET", "/api-tokens", as, "").Body.String(), "connect_qr") {
		t.Error("the QR code, which carries the token, is listed again")
	}

	dev := pushToken(0)
	good := registerBody(dev, "ios", "production", "com.example.patchmon")
	e.want(e.do("POST", "/mobile/devices", as, good), 403, "API token")
	for name, body := range map[string]string{
		"short token":  registerBody("abcd", "ios", "production", "com.example.patchmon"),
		"not hex":      registerBody(strings.Repeat("z", 64), "ios", "production", "com.example.patchmon"),
		"platform":     registerBody(dev, "android", "production", "com.example.patchmon"),
		"environment":  registerBody(dev, "ios", "staging", "com.example.patchmon"),
		"bundle":       registerBody(dev, "ios", "production", "patchmon"),
		"long name":    `{"device_token":"` + dev + `","platform":"ios","apns_environment":"production","bundle_id":"a.b","name":"` + strings.Repeat("n", 101) + `"}`,
		"invalid json": `nope`,
	} {
		if rec := e.do("POST", "/mobile/devices", created.Token, body); rec.Code != 400 {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body.String())
		}
	}

	// Upper-case hex is the same device.
	e.want(e.do("POST", "/mobile/devices", created.Token, strings.Replace(good, dev, strings.ToUpper(dev), 1)), 200, `"platform":"ios"`)
	rec = e.do("POST", "/mobile/devices", created.Token, registerBody(dev, "ipados", "sandbox", "com.example.patchmon"))
	e.want(rec, 200, `"apns_environment":"sandbox"`)
	var device struct{ ID string }
	_ = json.Unmarshal(rec.Body.Bytes(), &device)

	list := e.do("GET", "/mobile/devices", created.Token, "")
	e.want(list, 200, device.ID)
	if strings.Contains(list.Body.String(), dev) {
		t.Error("the device list exposes the push token")
	}
	if n := strings.Count(list.Body.String(), `"id"`); n != 1 {
		t.Errorf("re-registering made %d devices, want 1", n)
	}
	e.want(e.do("GET", "/mobile/devices", as, ""), 200, device.ID)

	// Nobody else can see or remove it.
	other := e.login(e.user("superadmin"))
	e.want(e.do("GET", "/mobile/devices", other, ""), 200, "[]")
	e.want(e.do("DELETE", "/mobile/devices/"+device.ID, other, ""), 404, "")
	e.want(e.do("DELETE", "/mobile/devices/not-a-uuid", as, ""), 404, "")

	// Revoking the token forgets its devices, so they stop getting pushes.
	e.want(e.do("DELETE", "/api-tokens/"+created.ID, as, ""), 200, "")
	e.want(e.do("GET", "/mobile/devices", as, ""), 200, "[]")

	// The per-user cap still lets a registered device check in.
	tok := e.token(admin.ID, "can_view_hosts")
	for i := range 20 {
		e.want(e.do("POST", "/mobile/devices", tok, registerBody(pushToken(i+1), "ios", "production", "com.example.patchmon")), 200, "")
	}
	e.want(e.do("POST", "/mobile/devices", tok, registerBody(pushToken(99), "ios", "production", "com.example.patchmon")), 409, "limit")
	e.want(e.do("POST", "/mobile/devices", tok, registerBody(pushToken(1), "watchos", "production", "com.example.patchmon.watchkitapp")), 200, "watchos")

	rec = e.do("GET", "/mobile/devices", tok, "")
	var devices []struct{ ID string }
	_ = json.Unmarshal(rec.Body.Bytes(), &devices)
	e.want(e.do("DELETE", "/mobile/devices/"+devices[0].ID, tok, ""), 200, "")
	e.want(e.do("DELETE", "/mobile/devices/"+devices[0].ID, tok, ""), 404, "")
	e.want(e.do("POST", "/mobile/devices", tok, registerBody(pushToken(99), "ios", "production", "com.example.patchmon")), 200, "")

	// A token without can_view_hosts cannot register.
	e.want(e.do("POST", "/mobile/devices", e.token(admin.ID, "can_view_reports"), registerBody(pushToken(200), "ios", "production", "com.example.patchmon")), 403, tokenScopeRefused)
	_, _ = e.d.Exec(ctx, `DELETE FROM mobile_devices WHERE user_id = $1`, admin.ID)
}

func applePushKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestApplePushDestinationKeepsItsKeySecret(t *testing.T) {
	e := newApiTokenEnv(t)
	as := e.login(e.user("superadmin"))
	key := applePushKey(t)
	cfg := func(c map[string]any) string {
		b, _ := json.Marshal(map[string]any{"channel_type": "apple_push", "display_name": "Phones " + uuid.NewString()[:6], "config": c})
		return string(b)
	}
	valid := map[string]any{"team_id": "TEAM123456", "key_id": "KEY1234567", "bundle_id": "com.example.patchmon", "private_key": key, "user_ids": []string{" u1 ", "u1", ""}}

	for name, mut := range map[string]func(map[string]any){
		"no key":      func(c map[string]any) { delete(c, "private_key") },
		"bad key":     func(c map[string]any) { c["private_key"] = "nope" },
		"bad team":    func(c map[string]any) { c["team_id"] = "team" },
		"bad bundle":  func(c map[string]any) { c["bundle_id"] = "patchmon" },
		"bad user_id": func(c map[string]any) { c["user_ids"] = "u1" },
	} {
		c := map[string]any{}
		for k, v := range valid {
			c[k] = v
		}
		mut(c)
		if rec := e.do("POST", "/notifications/destinations", as, cfg(c)); rec.Code != 400 {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body.String())
		}
	}

	rec := e.do("POST", "/notifications/destinations", as, cfg(valid))
	e.want(rec, 201, "")
	var dest struct{ ID string }
	_ = json.Unmarshal(rec.Body.Bytes(), &dest)
	t.Cleanup(func() {
		_, _ = e.d.Exec(context.Background(), `DELETE FROM notification_destinations WHERE id = $1`, dest.ID)
	})
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatal("create echoes the private key")
	}

	readConfig := func() map[string]any {
		t.Helper()
		rec := e.do("GET", "/notifications/destinations/"+dest.ID+"/config", as, "")
		e.want(rec, 200, "")
		if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
			t.Fatal("config read returns the private key")
		}
		var out struct {
			Config map[string]any `json:"config"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.Config == nil {
			_ = json.Unmarshal(rec.Body.Bytes(), &out.Config)
		}
		return out.Config
	}
	got := readConfig()
	if got["private_key_set"] != true || got["team_id"] != "TEAM123456" {
		t.Fatalf("config %v", got)
	}
	if users, _ := got["user_ids"].([]any); len(users) != 1 || users[0] != "u1" {
		t.Errorf("user_ids = %v, want [u1]", got["user_ids"])
	}

	// Editing without pasting the key again keeps it.
	e.want(e.do("PUT", "/notifications/destinations/"+dest.ID, as, `{"config":{"team_id":"TEAM654321","key_id":"KEY1234567","bundle_id":"com.example.patchmon","private_key":""}}`), 200, "")
	got = readConfig()
	if got["private_key_set"] != true || got["team_id"] != "TEAM654321" {
		t.Fatalf("after edit, config %v", got)
	}
	var stored string
	if err := e.d.RawQueryRow(context.Background(), `SELECT config_encrypted FROM notification_destinations WHERE id = $1`, dest.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "PRIVATE KEY") {
		t.Error("the private key is stored unencrypted")
	}
	e.want(e.do("PUT", "/notifications/destinations/"+dest.ID, as, `{"config":{"team_id":"TEAM654321","key_id":"KEY1234567","bundle_id":"nope","private_key":""}}`), 400, "bundle_id")

	// Phones cannot receive scheduled reports; a destination deleted since is skipped.
	report := func(ids ...string) string {
		b, _ := json.Marshal(map[string]any{"name": "Weekly " + uuid.NewString()[:6], "cron_expr": "0 8 * * 1", "enabled": false, "destination_ids": ids})
		return string(b)
	}
	e.want(e.do("POST", "/notifications/scheduled-reports", as, report(dest.ID)), 400, "cannot receive scheduled reports")
	rec = e.do("POST", "/notifications/scheduled-reports", as, report(uuid.NewString()))
	e.want(rec, 201, "")
	var rep struct{ ID string }
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	t.Cleanup(func() {
		_, _ = e.d.Exec(context.Background(), `DELETE FROM scheduled_reports WHERE id = $1`, rep.ID)
	})
	e.want(e.do("PUT", "/notifications/scheduled-reports/"+rep.ID, as, report(dest.ID)), 400, "cannot receive scheduled reports")
}

// The mobile apps reach these routes with a user API token. Each must answer
// the token (not refuse it as off the allowlist), while the routes that spend
// money or call an AI provider stay closed.
func TestMobileApiTokenRoutes(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	tok := e.token(admin.ID, "can_view_hosts", "can_manage_hosts", "can_view_reports")
	id := uuid.NewString()

	rec := e.do("GET", "/security/ai-overview", tok, "")
	e.want(rec, 200, `"available":true`)
	var overview struct {
		AI          map[string]any  `json:"ai"`
		LatestBrief json.RawMessage `json:"latest_brief"`
		Reviews     []any           `json:"reviews"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"enabled", "configured", "insights_enabled", "triage_enabled", "brief_enabled", "correlation_enabled", "review_enabled", "accept_hints_enabled", "patch_priority_enabled", "config_explain_enabled", "incident_story_enabled", "security_ask_enabled"} {
		if _, ok := overview.AI[k].(bool); !ok {
			t.Errorf("ai.%s = %v, want a bool", k, overview.AI[k])
		}
	}
	if len(overview.AI) != 13 {
		t.Errorf("ai carries %d keys, want only the 13 flags: %v", len(overview.AI), overview.AI)
	}
	if overview.Reviews == nil {
		t.Error("reviews is not an array")
	}

	for _, c := range []struct {
		method, path, body string
		code               int
		contains           string
	}{
		{"GET", "/security/ai-reviews", "", 200, `"reviews"`},
		{"POST", "/security/ai-reviews/" + id + "/dismiss", "", 404, "not found"},
		{"POST", "/hosts/" + id + "/security/baseline", `{"kind":"listener","key":"tcp:22","action":"pin"}`, 404, ""},
		{"GET", "/compliance/frameworks", "", 200, `"frameworks"`},
		{"GET", "/compliance/frameworks/nist_800_171_r2", "", 200, `"disclaimer"`},
		{"GET", "/compliance/frameworks/nist_800_171_r2/controls/3.1.1", "", 200, `3.1.1`},
		{"GET", "/compliance/frameworks/nope", "", 404, ""},
		{"GET", "/alerts?condition_key=none", "", 200, `"success":true`},
		{"GET", "/hosts/" + id + "/security/events/" + id + "/context", "", 404, "Not found"},
		{"GET", "/hosts/" + id + "/security/patch-priority", "", 404, "Host not found"},
		{"GET", "/security/patch-priority?limit=5", "", 200, `"items"`},
	} {
		rec := e.do(c.method, c.path, tok, c.body)
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.contains) {
			t.Errorf("%s %s: got %d %.200s, want %d containing %q", c.method, c.path, rec.Code, rec.Body.String(), c.code, c.contains)
		}
	}

	for _, r := range [][2]string{{"POST", "/security/ai-brief"}, {"GET", "/ai/status"}, {"GET", "/ai/runs"}, {"PUT", "/hosts/" + id + "/security"}, {"POST", "/hosts/" + id + "/security/audit-rules/install"},
		{"POST", "/hosts/" + id + "/security/events/" + id + "/ai-hint"}, {"POST", "/hosts/" + id + "/security/patch-priority/explain"}} {
		e.want(e.do(r[0], r[1], tok, "{}"), 403, tokenRouteRefused)
	}

	// Each route still asks for its own permission.
	viewHosts := e.token(admin.ID, "can_view_hosts")
	e.want(e.do("GET", "/compliance/frameworks", viewHosts, ""), 403, tokenScopeRefused)
	e.want(e.do("POST", "/hosts/"+id+"/security/baseline", viewHosts, `{"kind":"listener","key":"tcp:22","action":"pin"}`), 403, tokenScopeRefused)
	e.want(e.do("GET", "/security/ai-overview", e.token(admin.ID, "can_view_reports"), ""), 403, tokenScopeRefused)
}

// A tapped push opens its alert with GET /alerts?condition_key=X&limit=1.
func TestAlertsConditionKeyFilter(t *testing.T) {
	e := newApiTokenEnv(t)
	ctx := context.Background()
	tok := e.token(e.user("superadmin").ID, "can_view_reports")

	var indexed bool
	if err := e.d.RawQueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE tablename = 'alerts' AND indexname = 'idx_alerts_condition_key')`).Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if !indexed {
		t.Error("idx_alerts_condition_key is missing; migration 000075 did not run")
	}

	key := "proc:" + uuid.NewString() + ":web_shell:sh>php-fpm>nginx"
	want, other, plain := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, a := range [][2]string{
		{want, `{"condition_key":"` + key + `","host_name":"web1"}`},
		{other, `{"condition_key":"` + key + `x"}`},
		{plain, `{"host_name":"web1"}`},
	} {
		if _, err := e.d.Exec(ctx, `INSERT INTO alerts (id, type, severity, title, message, metadata, updated_at)
			VALUES ($1, 'security_suspicious_process', 'critical', 't', 'm', $2::jsonb, NOW())`, a[0], a[1]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = e.d.Exec(ctx, `DELETE FROM alerts WHERE id = ANY($1)`, []string{want, other, plain}) })

	for _, q := range []string{"?condition_key=", "?limit=1&condition_key="} {
		rec := e.do("GET", "/alerts"+q+url.QueryEscape(key), tok, "")
		e.want(rec, 200, want)
		if body := rec.Body.String(); strings.Contains(body, other) || strings.Contains(body, plain) {
			t.Errorf("%s matched more than the exact key: %s", q, body)
		}
	}
	e.want(e.do("GET", "/alerts?condition_key="+url.QueryEscape(key+"x"), tok, ""), 200, other)
	e.want(e.do("GET", "/alerts?condition_key="+strings.Repeat("k", 4097), tok, ""), 400, "too long")
}
