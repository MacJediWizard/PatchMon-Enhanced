//go:build freebsd

package security

import (
	"context"
	"io"
	"os/exec"
	"time"
)

// kernelModules lists loaded kernel modules from kldstat. FreeBSD has no
// taint data, so every new module is only noted by the server.
func (h *procHost) kernelModules(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/kldstat")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	if err := cmd.Start(); err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	b, readErr := io.ReadAll(io.LimitReader(out, maxModulesLen))
	_, _ = io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	if readErr != nil {
		return Result{Status: StatusError, Reason: readErr.Error()}
	}
	var d ModulesData
	d.Modules, d.Truncated = parseKldstat(string(b))
	return Result{Status: StatusOK, Data: d, Hashed: true}
}
