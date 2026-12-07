package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/apns"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/hibiken/asynq"
)

// applePushClient is a var so tests can point it at a fake APNs. One client is
// shared so provider tokens are reused across deliveries, as Apple requires.
var applePushClient = sync.OnceValue(func() *apns.Client {
	return apns.NewClient(outboundClient(30 * time.Second))
})

// sendApplePush delivers the notification to every device registered under the
// destination's bundle ID (and its Watch app), limited to its users when set.
// It succeeds when any device received it, so a retry cannot send twice to the
// devices that did; tokens APNs reports as dead are forgotten.
func (h *NotificationDeliverHandler) sendApplePush(ctx context.Context, d *database.DB, plain string, p notifications.NotificationDeliverPayload) error {
	var cfg apns.Config
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return fmt.Errorf("apple push config: %w: %w", err, asynq.SkipRetry)
	}
	userIDs := cfg.UserIDs
	if userIDs == nil {
		userIDs = []string{}
	}
	devices, err := d.Queries.ListPushDevicesForBundle(ctx, db.ListPushDevicesForBundleParams{BundleID: cfg.BundleID, UserIds: userIDs})
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		return fmt.Errorf("no devices have registered for push under %s: %w", cfg.BundleID, asynq.SkipRetry)
	}

	n := applePushNotification(p)
	client := applePushClient()
	var sent, gone int
	var errs []error
	retryable := false
	for _, dev := range devices {
		err := client.Send(ctx, cfg, dev.DeviceToken, dev.ApnsEnvironment, dev.BundleID, n)
		if err == nil {
			sent++
			continue
		}
		var apnsErr *apns.Error
		if errors.As(err, &apnsErr) && apnsErr.DeviceGone() {
			gone++
			if derr := d.Queries.DeleteMobileDeviceByToken(ctx, dev.DeviceToken); derr != nil && h.log != nil {
				h.log.Warn("apple push: forget device failed", "device_id", dev.ID, "error", derr)
			}
			continue
		}
		if !errors.As(err, &apnsErr) || apnsErr.Status == http.StatusTooManyRequests || apnsErr.Status >= 500 {
			retryable = true
		}
		errs = append(errs, fmt.Errorf("device %s: %w", dev.ID, err))
	}
	if sent > 0 {
		if len(errs) > 0 && h.log != nil {
			h.log.Warn("apple push: some devices failed", "destination_id", p.DestinationID, "sent", sent, "error", errors.Join(errs...))
		}
		return nil
	}
	if len(errs) == 0 {
		return fmt.Errorf("all %d registered devices are no longer valid and were removed: %w", gone, asynq.SkipRetry)
	}
	err = errors.Join(errs...)
	if !retryable {
		err = fmt.Errorf("%w: %w", err, asynq.SkipRetry)
	}
	return err
}

func applePushNotification(p notifications.NotificationDeliverPayload) apns.Notification {
	title := strings.TrimSpace(p.Title)
	if title == "" {
		title = "PatchMon"
	}
	body := buildNtfyMessage(p)
	if body == "" {
		body = strings.TrimSpace(p.Message)
	}
	data := map[string]any{"event_type": p.EventType, "severity": p.Severity}
	for k, v := range map[string]string{
		"reference_type": p.ReferenceType,
		"reference_id":   p.ReferenceID,
		"host_id":        nocMetaStr(p.Metadata, "host_id"),
		"app_link":       nocMetaStr(p.Metadata, "app_link"),
	} {
		if v != "" {
			data[k] = v
		}
	}
	return apns.Notification{
		Title:         title,
		Body:          body,
		ThreadID:      p.EventType,
		CollapseID:    p.EventFingerprint,
		TimeSensitive: strings.EqualFold(p.Severity, "critical"),
		Data:          data,
	}
}
