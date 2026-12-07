package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testDevice = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

type seen struct {
	path, auth string
	header     http.Header
	body       map[string]any
}

// fakeAPNs answers each request with the next queued status and reason.
func fakeAPNs(t *testing.T, replies ...[2]string) (*Client, func() []seen) {
	t.Helper()
	var mu sync.Mutex
	var got []seen
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("APNs needs HTTP/2, got %s", r.Proto)
		}
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		i := len(got)
		got = append(got, seen{path: r.URL.Path, auth: r.Header.Get("authorization"), header: r.Header.Clone(), body: body})
		mu.Unlock()
		if i < len(replies) && replies[i][0] != "200" {
			code := map[string]int{"400": 400, "403": 403, "410": 410}[replies[i][0]]
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]string{"reason": replies[i][1]})
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := NewClient(srv.Client())
	c.hosts = map[string]string{EnvProduction: srv.URL, EnvSandbox: srv.URL}
	return c, func() []seen {
		mu.Lock()
		defer mu.Unlock()
		return append([]seen(nil), got...)
	}
}

func TestSend(t *testing.T) {
	key, p8 := newKey(t)
	cfg := Config{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "com.example.pm", PrivateKey: p8}
	c, requests := fakeAPNs(t)
	err := c.Send(context.Background(), cfg, testDevice, EnvProduction, "com.example.pm", Notification{
		Title: "Host down", Body: "web1 stopped reporting", ThreadID: "host_down",
		CollapseID: strings.Repeat("x", 80), TimeSensitive: true, Data: map[string]any{"host_id": "h1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := requests()[0]
	if r.path != "/3/device/"+testDevice {
		t.Errorf("path %s", r.path)
	}
	for h, want := range map[string]string{"apns-topic": "com.example.pm", "apns-push-type": "alert", "apns-priority": "10"} {
		if got := r.header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
	if n := len(r.header.Get("apns-collapse-id")); n != 64 {
		t.Errorf("collapse id is %d bytes, want 64", n)
	}
	tok, err := jwt.Parse(strings.TrimPrefix(r.auth, "bearer "), func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
		jwt.WithValidMethods([]string{"ES256"}))
	if err != nil {
		t.Fatalf("provider token: %v", err)
	}
	if tok.Header["kid"] != "KEY1234567" || tok.Claims.(jwt.MapClaims)["iss"] != "TEAM123456" {
		t.Errorf("token header %v claims %v", tok.Header, tok.Claims)
	}
	aps := r.body["aps"].(map[string]any)
	alert := aps["alert"].(map[string]any)
	if alert["title"] != "Host down" || aps["interruption-level"] != "time-sensitive" || aps["thread-id"] != "host_down" {
		t.Errorf("aps %v", aps)
	}
	if r.body["patchmon"].(map[string]any)["host_id"] != "h1" {
		t.Errorf("data %v", r.body["patchmon"])
	}
}

func TestSendReusesProviderToken(t *testing.T) {
	_, p8 := newKey(t)
	cfg := Config{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "com.example.pm", PrivateKey: p8}
	c, requests := fakeAPNs(t)
	now := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return now }
	send := func() {
		t.Helper()
		if err := c.Send(context.Background(), cfg, testDevice, EnvSandbox, "com.example.pm", Notification{Title: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	send()
	now = now.Add(30 * time.Minute)
	send()
	now = now.Add(20 * time.Minute)
	send()
	r := requests()
	if r[0].auth != r[1].auth {
		t.Error("a token 30 minutes old should be reused")
	}
	if r[1].auth == r[2].auth {
		t.Error("a token 50 minutes old should be replaced")
	}
}

func TestSendRetriesExpiredProviderTokenOnce(t *testing.T) {
	_, p8 := newKey(t)
	cfg := Config{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "com.example.pm", PrivateKey: p8}
	c, requests := fakeAPNs(t, [2]string{"403", "ExpiredProviderToken"}, [2]string{"403", "ExpiredProviderToken"})
	now := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { now = now.Add(time.Second); return now }
	err := c.Send(context.Background(), cfg, testDevice, EnvProduction, "com.example.pm", Notification{Title: "t"})
	var apnsErr *Error
	if !errors.As(err, &apnsErr) || apnsErr.Reason != "ExpiredProviderToken" {
		t.Fatalf("got %v", err)
	}
	r := requests()
	if len(r) != 2 || r[0].auth == r[1].auth {
		t.Fatalf("want one retry with a new token, got %d requests", len(r))
	}
}

func TestDeviceGone(t *testing.T) {
	_, p8 := newKey(t)
	cfg := Config{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "com.example.pm", PrivateKey: p8}
	for _, tc := range []struct {
		status, reason string
		gone           bool
	}{
		{"410", "Unregistered", true},
		{"400", "BadDeviceToken", true},
		{"400", "DeviceTokenNotForTopic", true},
		{"400", "PayloadTooLarge", false},
		{"403", "InvalidProviderToken", false},
	} {
		c, _ := fakeAPNs(t, [2]string{tc.status, tc.reason})
		err := c.Send(context.Background(), cfg, testDevice, EnvProduction, "com.example.pm", Notification{Title: "t"})
		var apnsErr *Error
		if !errors.As(err, &apnsErr) || apnsErr.DeviceGone() != tc.gone {
			t.Errorf("%s %s: got %v, gone want %v", tc.status, tc.reason, err, tc.gone)
		}
	}
	c, requests := fakeAPNs(t)
	err := c.Send(context.Background(), cfg, "not-hex", EnvProduction, "com.example.pm", Notification{Title: "t"})
	var apnsErr *Error
	if !errors.As(err, &apnsErr) || !apnsErr.DeviceGone() || len(requests()) != 0 {
		t.Errorf("a malformed token must be refused without a request: %v", err)
	}
	if err := c.Send(context.Background(), cfg, testDevice, "staging", "com.example.pm", Notification{}); err == nil {
		t.Error("unknown environment accepted")
	}
}

func TestConfigValidate(t *testing.T) {
	_, p8 := newKey(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	ok := Config{TeamID: "TEAM123456", KeyID: "KEY1234567", BundleID: "com.example.pm", PrivateKey: p8}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Config){
		"short team":   func(c *Config) { c.TeamID = "TEAM" },
		"lower key id": func(c *Config) { c.KeyID = "key1234567" },
		"bundle":       func(c *Config) { c.BundleID = "patchmon" },
		"not pem":      func(c *Config) { c.PrivateKey = "abc" },
		"rsa key":      func(c *Config) { c.PrivateKey = rsaPEM },
	} {
		c := ok
		mut(&c)
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPayloadTruncates(t *testing.T) {
	b, err := payload(Notification{Title: strings.Repeat("é", 500), Body: strings.Repeat("界", 5000)})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 4096 {
		t.Fatalf("payload is %d bytes, over the APNs limit", len(b))
	}
	if got := truncateBytes("ab界", 3); got != "ab" {
		t.Errorf("truncateBytes split a rune: %q", got)
	}
}
