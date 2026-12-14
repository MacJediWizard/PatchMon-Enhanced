package commands

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"time"

	"patchmon-agent/internal/client"
	"patchmon-agent/internal/integrations/security"
	"patchmon-agent/pkg/models"
)

// securityFirstDelay keeps the first security report clear of the startup
// report and integration sync.
const securityFirstDelay = 45 * time.Second

// securityServer adapts the HTTP client to security.Server.
type securityServer struct{ c *client.Client }

func (s securityServer) Config(ctx context.Context) (*models.SecurityConfig, error) {
	resp, err := s.c.GetIntegrationStatus(ctx)
	if err != nil {
		return nil, err
	}
	if !resp.Success {
		return nil, errors.New("integration status request was not successful")
	}
	return resp.SecurityConfig, nil
}

func (s securityServer) Send(ctx context.Context, r *models.SecurityReport) (*models.SecurityReportResponse, error) {
	resp, err := s.c.SendSecurityReport(ctx, r)
	if errors.Is(err, client.ErrSecurityDisabled) {
		return nil, security.ErrDisabled
	}
	return resp, err
}

// startSecurityWatchdog runs the security checks in the background until ctx
// is cancelled. It makes no requests while the server does not advertise the
// "security" capability, so it is inert against older servers.
func startSecurityWatchdog(ctx context.Context, c *client.Client) {
	host := security.NewHost(filepath.Dir(cfgManager.GetConfigFile()))
	r := security.NewRunner(host, securityServer{c: c}, serverAcceptsSecurity.Load, logger)
	securityRunner.Store(r)
	go r.Run(ctx, securityFirstDelay)
}

// securityRunner is the running watchdog, for the server's check-now command.
var securityRunner atomic.Pointer[security.Runner]

// requestSecurityCheckNow runs the security checks at once, as the server
// asked. The runner drops requests made within 30 seconds of the last check.
func requestSecurityCheckNow() {
	r := securityRunner.Load()
	if r == nil {
		logger.Info("security_check_now ignored: the watchdog is not running")
		return
	}
	if !r.RequestNow() {
		logger.Info("security_check_now ignored: the last check was under 30 seconds ago")
	}
}
