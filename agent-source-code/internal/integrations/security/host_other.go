//go:build !linux && !freebsd && !windows

package security

import (
	"context"

	"patchmon-agent/pkg/models"
)

const reasonOtherOS = "not available on this operating system yet"

// unsupportedChecks covers every check: this OS has no collectors.
var unsupportedChecks = func() map[string]string {
	m := make(map[string]string, len(allChecks))
	for _, c := range allChecks {
		m[c] = reasonOtherOS
	}
	return m
}()

// otherHost reports every check as unsupported until this OS has collectors.
type otherHost struct{}

// NewHost returns the collector for this operating system.
func NewHost(string) Host { return otherHost{} }

func (otherHost) Collect(context.Context, string, Env) Result {
	return unsupported(reasonOtherOS)
}

func (otherHost) System() *models.SecuritySystem { return nil }
