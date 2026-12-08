package queue

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"

	"github.com/PatchMon/PatchMon/server-source-code/internal/apns"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

type pushSeen struct{ device, topic string }

// fakeApplePush stands in for APNs: every request, whichever APNs host it was
// addressed to, reaches a local HTTP/2 server that answers per device token.
type fakeApplePush struct {
	mu      sync.Mutex
	seen    []pushSeen
	replies map[string]int // device token -> status; missing means 200
}

func (f *fakeApplePush) got() []pushSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]pushSeen(nil), f.seen...)
}

type rewriteTransport struct {
	to   *url.URL
	next http.RoundTripper
}

func (rt rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = rt.to.Scheme, rt.to.Host
	return rt.next.RoundTrip(r)
}

func newFakeApplePush(t *testing.T) *fakeApplePush {
	t.Helper()
	f := &fakeApplePush{replies: map[string]int{}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		device := strings.TrimPrefix(r.URL.Path, "/3/device/")
		f.mu.Lock()
		f.seen = append(f.seen, pushSeen{device, r.Header.Get("apns-topic")})
		status, ok := f.replies[device]
		f.mu.Unlock()
		if !ok {
			return
		}
		w.WriteHeader(status)
		reason := map[int]string{410: "Unregistered", 400: "PayloadTooLarge", 500: "InternalServerError"}[status]
		_ = json.NewEncoder(w).Encode(map[string]string{"reason": reason})
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	to, _ := url.Parse(srv.URL)
	hc := srv.Client()
	hc.Transport = rewriteTransport{to: to, next: hc.Transport}
	client := apns.NewClient(hc)
	prev := applePushClient
	applePushClient = func() *apns.Client { return client }
	t.Cleanup(func() { applePushClient = prev })
	return f
}

type pushFixture struct {
	t      *testing.T
	d      *database.DB
	bundle string
}

func newPushFixture(t *testing.T) *pushFixture {
	return &pushFixture{t: t, d: pgtest.Open(t), bundle: "com.test.pm" + uuid.NewString()[:8]}
}

func (fx *pushFixture) run(sql string, args ...any) {
	fx.t.Helper()
	if _, err := fx.d.Exec(context.Background(), sql, args...); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx *pushFixture) user(role string) string {
	fx.t.Helper()
	id := uuid.NewString()
	fx.run(`INSERT INTO users (id, username, email, role, is_active, updated_at) VALUES ($1, $2, $3, $4, true, now())`,
		id, "push-"+id, id+"@example.test", role)
	fx.t.Cleanup(func() { _, _ = fx.d.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
	return id
}

func (fx *pushFixture) token(userID, expiry string, scopes ...string) string {
	fx.t.Helper()
	id := uuid.NewString()
	fx.run(`INSERT INTO user_api_tokens (id, user_id, name, token_hash, scopes, expires_at) VALUES ($1, $2, 't', $3, $4, now() + $5::interval)`,
		id, userID, uuid.NewString(), scopes, expiry)
	return id
}

// device registers a push token for the user and returns it.
func (fx *pushFixture) device(userID, tokenID, bundle string) string {
	fx.t.Helper()
	hex := strings.ReplaceAll(uuid.NewString(), "-", "")
	dev := hex + hex
	fx.run(`INSERT INTO mobile_devices (id, user_id, api_token_id, device_token, platform, apns_environment, bundle_id) VALUES ($1, $2, $3, $4, 'ios', 'production', $5)`,
		uuid.NewString(), userID, tokenID, dev, bundle)
	return dev
}

func (fx *pushFixture) config(userIDs ...string) string {
	fx.t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fx.t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		fx.t.Fatal(err)
	}
	b, _ := json.Marshal(apns.Config{
		TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: fx.bundle,
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), UserIDs: userIDs,
	})
	return string(b)
}

func (fx *pushFixture) registered(dev string) bool {
	fx.t.Helper()
	var n int
	if err := fx.d.RawQueryRow(context.Background(), `SELECT COUNT(*) FROM mobile_devices WHERE device_token = $1`, dev).Scan(&n); err != nil {
		fx.t.Fatal(err)
	}
	return n == 1
}

func TestSendApplePushReachesOnlyDevicesAllowedToSeeHosts(t *testing.T) {
	fx := newPushFixture(t)
	apnsFake := newFakeApplePush(t)
	ctx := context.Background()

	admin := fx.user("admin")
	tok := fx.token(admin, "1 day", "can_view_hosts")
	phone := fx.device(admin, tok, fx.bundle)
	watch := fx.device(admin, tok, fx.bundle+".watchkitapp")
	gone := fx.device(admin, tok, fx.bundle)
	apnsFake.replies[gone] = http.StatusGone
	fx.device(admin, tok, "com.other.app")

	noScope := fx.user("admin")
	fx.device(noScope, fx.token(noScope, "1 day", "can_view_reports"), fx.bundle)
	expired := fx.user("admin")
	fx.device(expired, fx.token(expired, "-1 day", "can_view_hosts"), fx.bundle)
	inactive := fx.user("admin")
	fx.device(inactive, fx.token(inactive, "1 day", "can_view_hosts"), fx.bundle)
	fx.run(`UPDATE users SET is_active = false WHERE id = $1`, inactive)
	role := "no-hosts-" + uuid.NewString()[:8]
	fx.run(`INSERT INTO role_permissions (id, role, can_view_hosts, updated_at) VALUES ($1, $2, false, NOW())`, uuid.NewString(), role)
	t.Cleanup(func() { _, _ = fx.d.Exec(ctx, `DELETE FROM role_permissions WHERE role = $1`, role) })
	demoted := fx.user(role)
	fx.device(demoted, fx.token(demoted, "1 day", "can_view_hosts"), fx.bundle)

	h := &NotificationDeliverHandler{}
	if err := h.sendApplePush(ctx, fx.d, fx.config(), testPayload()); err != nil {
		t.Fatalf("sendApplePush: %v", err)
	}
	want := map[string]string{phone: fx.bundle, watch: fx.bundle + ".watchkitapp", gone: fx.bundle}
	got := apnsFake.got()
	if len(got) != len(want) {
		t.Fatalf("pushed to %d devices, want %d: %v", len(got), len(want), got)
	}
	for _, s := range got {
		if want[s.device] != s.topic {
			t.Errorf("pushed to %s with topic %q, want %q", s.device, s.topic, want[s.device])
		}
	}
	if fx.registered(gone) {
		t.Error("a device APNs reported as gone is still registered")
	}
	if !fx.registered(phone) {
		t.Error("a working device was removed")
	}
}

func TestSendApplePushLimitsToUsers(t *testing.T) {
	fx := newPushFixture(t)
	apnsFake := newFakeApplePush(t)
	a, b := fx.user("admin"), fx.user("admin")
	devA := fx.device(a, fx.token(a, "1 day", "can_view_hosts"), fx.bundle)
	fx.device(b, fx.token(b, "1 day", "can_view_hosts"), fx.bundle)

	h := &NotificationDeliverHandler{}
	if err := h.sendApplePush(context.Background(), fx.d, fx.config(a), testPayload()); err != nil {
		t.Fatal(err)
	}
	if got := apnsFake.got(); len(got) != 1 || got[0].device != devA {
		t.Fatalf("pushed to %v, want only %s", got, devA)
	}
}

func TestSendApplePushRetries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int // 0: no device registered
		wantRetry bool
	}{
		{"apns down", http.StatusInternalServerError, true},
		{"rejected payload", http.StatusBadRequest, false},
		{"all gone", http.StatusGone, false},
		{"no devices", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPushFixture(t)
			apnsFake := newFakeApplePush(t)
			if tc.status != 0 {
				u := fx.user("admin")
				apnsFake.replies[fx.device(u, fx.token(u, "1 day", "can_view_hosts"), fx.bundle)] = tc.status
			}
			h := &NotificationDeliverHandler{}
			err := h.sendApplePush(context.Background(), fx.d, fx.config(), testPayload())
			if err == nil {
				t.Fatal("want an error")
			}
			if retry := !errors.Is(err, asynq.SkipRetry); retry != tc.wantRetry {
				t.Errorf("retry = %v, want %v (%v)", retry, tc.wantRetry, err)
			}
		})
	}
	h := &NotificationDeliverHandler{}
	if err := h.sendApplePush(context.Background(), nil, "not json", testPayload()); !errors.Is(err, asynq.SkipRetry) {
		t.Errorf("a broken config should not retry: %v", err)
	}
}

func TestApplePushNotification(t *testing.T) {
	p := testPayload()
	p.EventFingerprint = "fp-1"
	n := applePushNotification(p)
	if n.Title != "Host is down" || n.Body == "" || !n.TimeSensitive || n.CollapseID != "fp-1" || n.ThreadID != "host_down" {
		t.Errorf("notification %+v", n)
	}
	if n.Data["app_link"] != "https://patchmon.example/hosts/abc-123" || n.Data["reference_id"] != "abc-123" {
		t.Errorf("data %v", n.Data)
	}
	p.Title, p.Severity = "", "warning"
	if n := applePushNotification(p); n.Title != "PatchMon" || n.TimeSensitive {
		t.Errorf("notification %+v", n)
	}
}

func TestApplePushNotificationResolutionKeys(t *testing.T) {
	p := testPayload()
	p.EventType, p.Severity = "security_brute_force_resolved", "informational"
	p.Metadata = map[string]interface{}{
		"host_id":        "abc-123",
		"host_name":      "web-01",
		"condition_key":  "auth:abc-123:203.0.113.9",
		"resolves":       "security_brute_force",
		"alert_severity": "warning",
	}
	n := applePushNotification(p)
	for k, want := range map[string]any{
		"event_type":     "security_brute_force_resolved",
		"severity":       "informational",
		"host_id":        "abc-123",
		"host_name":      "web-01",
		"condition_key":  "auth:abc-123:203.0.113.9",
		"resolves":       "security_brute_force",
		"alert_severity": "warning",
		"resolved":       true,
	} {
		if n.Data[k] != want {
			t.Errorf("data[%q] = %v, want %v", k, n.Data[k], want)
		}
	}
	if n.ThreadID != "security_brute_force" {
		t.Errorf("a clear should join its alert's thread, got %q", n.ThreadID)
	}
	for _, k := range []string{"reminder", "event_id", "host_ids"} {
		if _, ok := n.Data[k]; ok {
			t.Errorf("unset key %q sent: %v", k, n.Data[k])
		}
	}
}

func TestApplePushNotificationStandaloneRecovered(t *testing.T) {
	p := testPayload()
	p.EventType, p.Severity = "host_recovered", "informational"
	p.Metadata = map[string]interface{}{"host_id": "abc-123", "host_name": "web-01", notifications.MetaStandalone: true}
	n := applePushNotification(p)
	if _, ok := n.Data["resolved"]; ok || n.ThreadID != "host_recovered" {
		t.Errorf("standalone host_recovered sent as a clear: thread %q data %v", n.ThreadID, n.Data)
	}
}

func TestApplePushNotificationFiringKeys(t *testing.T) {
	p := testPayload()
	p.EventType = "security_incident"
	ids := []interface{}{"h1", "", "h2"}
	for i := range 20 {
		ids = append(ids, fmt.Sprintf("extra-%d", i))
	}
	p.Metadata = map[string]interface{}{
		"event_id":      "ev-1",
		"host_ids":      ids,
		"reminder":      true,
		"condition_key": strings.Repeat("k", maxPushDataString+1),
	}
	n := applePushNotification(p)
	if n.ThreadID != "security_incident" {
		t.Errorf("thread %q", n.ThreadID)
	}
	if n.Data["event_id"] != "ev-1" || n.Data["reminder"] != true {
		t.Errorf("data %v", n.Data)
	}
	if _, ok := n.Data["resolved"]; ok {
		t.Error("a firing alert was marked resolved")
	}
	if _, ok := n.Data["condition_key"]; ok {
		t.Error("an oversized condition_key was sent")
	}
	got, _ := n.Data["host_ids"].([]string)
	if len(got) != maxPushHostIDs || got[0] != "h1" || got[1] != "h2" {
		t.Errorf("host_ids %v", got)
	}
	if b, err := json.Marshal(n.Data); err != nil || len(b) > 1024 {
		t.Errorf("data is %d bytes (%v)", len(b), err)
	}
	// A reminder flag that did not survive as a bool is not sent.
	p.Metadata = map[string]interface{}{"reminder": "yes"}
	if _, ok := applePushNotification(p).Data["reminder"]; ok {
		t.Error("non-bool reminder sent")
	}
}

func TestPushCollapseID(t *testing.T) {
	fp := strings.Repeat("a", 64)
	if got := pushCollapseID(fp); got != fp {
		t.Errorf("a 64-byte fingerprint was changed: %q", got)
	}
	long := strings.Repeat("b", 65)
	got := pushCollapseID(long)
	if len(got) != 64 || got == long[:64] {
		t.Errorf("long id %q", got)
	}
	if pushCollapseID(long+"x") == got {
		t.Error("two long ids sharing a prefix collapse together")
	}
	if pushCollapseID("") != "" {
		t.Error("empty id should stay empty")
	}
}

// TestSendInternalSkipsResolutions lives here with the other delivery tests:
// a clear delivered to Internal Alerts must not open an active alert.
func TestSendInternalSkipsResolutions(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO settings (id, updated_at) SELECT 's1', now() WHERE NOT EXISTS (SELECT 1 FROM settings)`,
		`UPDATE settings SET alerts_enabled = true`,
	} {
		if _, err := d.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	h := &NotificationDeliverHandler{}
	countAlerts := func(key string) int {
		t.Helper()
		var n int
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM alerts WHERE metadata->>'condition_key' = $1`, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Control: the firing type does open an alert, so the check below can fail.
	firingKey := "e3:" + uuid.NewString()
	t.Cleanup(func() {
		_, _ = d.Exec(context.Background(), `DELETE FROM alerts WHERE metadata->>'condition_key' = $1`, firingKey)
	})
	if err := h.sendInternal(ctx, d, notifications.NotificationDeliverPayload{
		ChannelType: "internal", EventType: "security_brute_force", Severity: "warning", Title: "brute force",
		Metadata: map[string]interface{}{"condition_key": firingKey},
	}); err != nil {
		t.Fatal(err)
	}
	if n := countAlerts(firingKey); n != 1 {
		t.Fatalf("firing alert opened %d alert(s), want 1", n)
	}

	for _, typ := range []string{"security_brute_force_resolved", "host_recovered", "host_disk_filling_resolved"} {
		if _, ok := notifications.ResolutionOf(typ); !ok {
			t.Fatalf("%s is not registered as a resolution", typ)
		}
		key := "e3:" + uuid.NewString()
		p := notifications.NotificationDeliverPayload{
			ChannelType: "internal", EventType: typ, Severity: "informational", Title: "cleared",
			Metadata: map[string]interface{}{"condition_key": key},
		}
		if err := h.sendInternal(ctx, d, p); err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if n := countAlerts(key); n != 0 {
			t.Errorf("%s opened %d alert(s)", typ, n)
		}
	}
}
