package handler

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/PatchMon/PatchMon/server-source-code/internal/apns"
)

const (
	applePushChannel   = "apple_push"
	maxApplePushUsers  = 500
	applePushKeyField  = "private_key"
	applePushKeySetKey = "private_key_set"
)

func isApplePush(channelType string) bool {
	return strings.EqualFold(strings.TrimSpace(channelType), applePushChannel)
}

// normalizeApplePushConfig validates an apple_push config and returns it in its
// stored form. A blank private_key keeps the one in storedPlain, so editing the
// destination does not require pasting the key again.
func normalizeApplePushConfig(raw map[string]interface{}, storedPlain string) (map[string]interface{}, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var c apns.Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, errors.New("config has the wrong shape for Apple push")
	}
	c.TeamID = strings.TrimSpace(c.TeamID)
	c.KeyID = strings.TrimSpace(c.KeyID)
	c.BundleID = strings.TrimSpace(c.BundleID)
	c.PrivateKey = strings.TrimSpace(c.PrivateKey)
	if c.PrivateKey == "" && storedPlain != "" {
		var stored apns.Config
		if json.Unmarshal([]byte(storedPlain), &stored) == nil {
			c.PrivateKey = stored.PrivateKey
		}
	}
	if c.PrivateKey == "" {
		return nil, errors.New("private_key is required: paste the contents of the .p8 file")
	}
	users := make([]string, 0, len(c.UserIDs))
	seen := map[string]bool{}
	for _, u := range c.UserIDs {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			users = append(users, u)
		}
	}
	if len(users) > maxApplePushUsers {
		return nil, errors.New("too many user_ids")
	}
	c.UserIDs = users
	if err := c.Validate(); err != nil {
		return nil, err
	}
	out := map[string]interface{}{}
	b, _ = json.Marshal(c)
	_ = json.Unmarshal(b, &out)
	return out, nil
}

// redactApplePushConfig replaces the private key with whether one is stored.
func redactApplePushConfig(cfg map[string]interface{}) {
	k, _ := cfg[applePushKeyField].(string)
	delete(cfg, applePushKeyField)
	cfg[applePushKeySetKey] = strings.TrimSpace(k) != ""
}
