//go:build !linux

package security

import (
	"context"
	"errors"
)

// InstallAuditd is only available on Linux.
func InstallAuditd(context.Context) error {
	return errors.New("auditd can only be installed on Linux")
}
