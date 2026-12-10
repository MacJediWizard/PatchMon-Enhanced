//go:build freebsd

package security

import "context"

// systemdUnits is never reached on FreeBSD (unsupportedChecks lists it); it
// exists so the shared Collect switch builds.
func (h *procHost) systemdUnits(context.Context, Env) Result {
	return unsupported(unsupportedChecks[SystemdUnits])
}
