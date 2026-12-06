//go:build !linux

package security

import (
	"context"
	"errors"
)

// InstallAuditRules is only available on Linux.
func InstallAuditRules(context.Context) error {
	return errors.New("audit rules can only be installed on Linux")
}
