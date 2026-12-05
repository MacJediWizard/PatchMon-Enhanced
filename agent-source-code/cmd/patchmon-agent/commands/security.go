package commands

import (
	"context"
	"errors"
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
	r := security.NewRunner(security.NewHost(), securityServer{c: c}, serverAcceptsSecurity.Load, logger)
	go r.Run(ctx, securityFirstDelay)
}
