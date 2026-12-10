package store

import "testing"

func TestValidSSHBaselineKeyCAEntries(t *testing.T) {
	good := []string{
		"ca|" + testFP(1),
		"ca|bad:" + testH16(2),
		"ca|big:/etc/ssh/ca.pub",
		"ca|link:/etc/ssh/ca.pub#" + testH16(3),
	}
	for _, k := range good {
		if !validSSHBaselineKey(k, "ca", "ca") {
			t.Errorf("%q must be accepted for a CA file", k)
		}
	}
	bad := []string{
		"ca|principal:" + testH16(1),
		"ca|nope",
		"ca|link:/etc/ssh/ca.pub",
		testUser(1) + "|" + testFP(1) + "|",
	}
	for _, k := range bad {
		if validSSHBaselineKey(k, "ca", "ca") {
			t.Errorf("%q must be rejected for a CA file", k)
		}
	}
	if !validSSHBaselineKey(testUser(1)+"|big:/home/x/.ssh/authorized_keys", testUser(1), "user") {
		t.Error("a user's oversized-file entry must still be accepted")
	}
}
