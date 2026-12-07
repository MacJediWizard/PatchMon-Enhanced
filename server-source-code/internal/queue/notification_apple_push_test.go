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
