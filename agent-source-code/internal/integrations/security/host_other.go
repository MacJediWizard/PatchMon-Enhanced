//go:build !linux

package security

import (
	"context"
	"errors"

	"patchmon-agent/pkg/models"
)

// otherHost reports every check as unsupported until this OS has collectors.
type otherHost struct{}

// NewHost returns the collector for this operating system.
func NewHost(string) Host { return otherHost{} }

func (otherHost) Collect(context.Context, string, Env) Result {
	return unsupported("not available on this operating system yet")
}

func (otherHost) System() *models.SecuritySystem { return nil }

// InstallAuditRules is only available on Linux.
func InstallAuditRules(context.Context) error {
	return errors.New("audit rules can only be installed on Linux")
}
