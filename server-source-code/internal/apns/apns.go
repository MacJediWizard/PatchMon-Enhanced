// Package apns sends push notifications to the PatchMon iPhone, iPad and Apple
// Watch apps through Apple Push Notification service, authenticating with a
// token-based (.p8) key.
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

// APNs environments a device can be registered under.
const (
	EnvSandbox    = "sandbox"
	EnvProduction = "production"
)

var (
	appleIDPattern  = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	bundlePattern   = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	tokenHexPattern = regexp.MustCompile(`^[0-9a-f]{64,200}$`)
)

// Config is the apple_push destination config. PrivateKey is the contents of
// the .p8 file Apple issues for the key.
type Config struct {
	TeamID     string   `json:"team_id"`
	KeyID      string   `json:"key_id"`
	BundleID   string   `json:"bundle_id"`
	PrivateKey string   `json:"private_key"`
	UserIDs    []string `json:"user_ids,omitempty"`
}

// Validate checks the identifiers' format and that the key parses.
func (c Config) Validate() error {
	if !appleIDPattern.MatchString(c.TeamID) {
		return errors.New("team_id must be the 10-character Team ID from your Apple Developer account")
	}
	if !appleIDPattern.MatchString(c.KeyID) {
		return errors.New("key_id must be the 10-character Key ID of the APNs key")
	}
	if !ValidBundleID(c.BundleID) {
		return errors.New("bundle_id must be the app's bundle ID, such as com.example.patchmon")
	}
	if _, err := ParseKey(c.PrivateKey); err != nil {
		return err
	}
	return nil
}

// ValidBundleID reports whether s looks like a bundle ID.
func ValidBundleID(s string) bool {
	return len(s) <= 155 && bundlePattern.MatchString(s)
}

// ValidDeviceToken reports whether s is a hex device token as the apps send it.
func ValidDeviceToken(s string) bool {
	return tokenHexPattern.MatchString(s)
}

// ParseKey parses the PEM contents of a .p8 APNs key, which must be a P-256
// ECDSA key in PKCS#8 form.
func ParseKey(p8 string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(p8)))
	if block == nil {
		return nil, errors.New("private_key must be the contents of the .p8 file, including the BEGIN and END lines")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("private_key is not a valid .p8 key")
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("private_key must be an APNs key (ECDSA P-256)")
	}
	return ec, nil
}

// Notification is one alert to show on a device.
type Notification struct {
	Title string
	Body  string
	// ThreadID groups related notifications on the device.
	ThreadID string
	// CollapseID replaces an earlier notification with the same ID. At most 64 bytes.
	CollapseID string
	// TimeSensitive breaks through Focus; used for critical alerts.
	TimeSensitive bool
	// Data is sent alongside the alert for the app to open the right screen.
	Data map[string]any
}

// Error is a request APNs refused.
type Error struct {
	Status int
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("apns: %d %s", e.Status, e.Reason)
}

// DeviceGone reports whether APNs says the device token will never work again,
// so it should be forgotten.
func (e *Error) DeviceGone() bool {
	switch e.Reason {
	case "BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic":
		return true
	}
	return e.Status == http.StatusGone
}

const (
	tokenLifetime = 45 * time.Minute // Apple rejects tokens older than an hour
	maxTitleBytes = 256
	maxBodyBytes  = 3000 // with the title and data, keeps the payload under the 4 KB limit
)

type cachedToken struct {
	jwt    string
	issued time.Time
}

// Client sends notifications. It is safe for concurrent use and caches one
// provider token per key, as Apple limits how often a new one may be made.
type Client struct {
	http  *http.Client
	hosts map[string]string
	now   func() time.Time

	mu     sync.Mutex
	tokens map[string]cachedToken
}

// NewClient returns a client that sends through hc, which must speak HTTP/2.
func NewClient(hc *http.Client) *Client {
	return &Client{
		http: hc,
		hosts: map[string]string{
			EnvProduction: "https://api.push.apple.com",
			EnvSandbox:    "https://api.sandbox.push.apple.com",
		},
		now:    time.Now,
		tokens: map[string]cachedToken{},
	}
}

// Send delivers n to one device. env is the device's APNs environment and topic
// its bundle ID.
func (c *Client) Send(ctx context.Context, cfg Config, deviceToken, env, topic string, n Notification) error {
	host, ok := c.hosts[env]
	if !ok {
		return fmt.Errorf("apns: unknown environment %q", env)
	}
	if !ValidDeviceToken(deviceToken) {
		return &Error{Status: http.StatusBadRequest, Reason: "BadDeviceToken"}
	}
	body, err := payload(n)
	if err != nil {
		return err
	}
	err = c.post(ctx, cfg, host+"/3/device/"+deviceToken, topic, n, body)
	var apnsErr *Error
	if errors.As(err, &apnsErr) && apnsErr.Reason == "ExpiredProviderToken" {
		c.dropToken(cfg)
		err = c.post(ctx, cfg, host+"/3/device/"+deviceToken, topic, n, body)
	}
	return err
}

func (c *Client) post(ctx context.Context, cfg Config, url, topic string, n Notification, body []byte) error {
	tok, err := c.providerToken(cfg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+tok)
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("content-type", "application/json")
	if n.CollapseID != "" {
		req.Header.Set("apns-collapse-id", truncateBytes(n.CollapseID, 64))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("apns: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&r)
	return &Error{Status: resp.StatusCode, Reason: r.Reason}
}

func tokenCacheKey(cfg Config) string {
	sum := sha256.Sum256([]byte(cfg.TeamID + "\x00" + cfg.KeyID + "\x00" + cfg.PrivateKey))
	return hex.EncodeToString(sum[:])
}

func (c *Client) providerToken(cfg Config) (string, error) {
	key := tokenCacheKey(cfg)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.tokens[key]; ok && now.Sub(t.issued) < tokenLifetime {
		return t.jwt, nil
	}
	pk, err := ParseKey(cfg.PrivateKey)
	if err != nil {
		return "", err
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": cfg.TeamID, "iat": now.Unix()})
	t.Header["kid"] = cfg.KeyID
	s, err := t.SignedString(pk)
	if err != nil {
		return "", fmt.Errorf("apns: sign provider token: %w", err)
	}
	c.tokens[key] = cachedToken{jwt: s, issued: now}
	return s, nil
}

func (c *Client) dropToken(cfg Config) {
	c.mu.Lock()
	delete(c.tokens, tokenCacheKey(cfg))
	c.mu.Unlock()
}

func payload(n Notification) ([]byte, error) {
	aps := map[string]any{
		"alert": map[string]string{"title": ellipsize(n.Title, maxTitleBytes), "body": ellipsize(n.Body, maxBodyBytes)},
		"sound": "default",
	}
	if n.ThreadID != "" {
		aps["thread-id"] = n.ThreadID
	}
	if n.TimeSensitive {
		aps["interruption-level"] = "time-sensitive"
	}
	p := map[string]any{"aps": aps}
	if len(n.Data) > 0 {
		p["patchmon"] = n.Data
	}
	return json.Marshal(p)
}

// ellipsize shortens s to at most n bytes, ending in an ellipsis when cut.
func ellipsize(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return truncateBytes(s, n-len("…")) + "…"
}

func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
