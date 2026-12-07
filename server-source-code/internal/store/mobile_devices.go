package store

import (
	"context"
	"errors"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
)

// MaxMobileDevices caps how many devices one user may register for push.
const MaxMobileDevices = 20

// ErrTooManyMobileDevices is returned by Register when the user is at MaxMobileDevices.
var ErrTooManyMobileDevices = errors.New("too many mobile devices")

// MobileDevicesStore keeps the Apple devices that receive push notifications.
type MobileDevicesStore struct {
	db database.DBProvider
}

// NewMobileDevicesStore creates a mobile devices store.
func NewMobileDevicesStore(db database.DBProvider) *MobileDevicesStore {
	return &MobileDevicesStore{db: db}
}

// MobileDevice is the JSON shape of a registered device. The push token is
// never returned: it is only of use for sending to the device.
type MobileDevice struct {
	ID              string    `json:"id"`
	Platform        string    `json:"platform"`
	ApnsEnvironment string    `json:"apns_environment"`
	BundleID        string    `json:"bundle_id"`
	Name            string    `json:"name"`
	CreatedAt       time.Time `json:"created_at"`
	LastSeenAt      time.Time `json:"last_seen_at"`
}

// Register adds the device or, for a push token already known, refreshes it and
// moves it to this user and token. The user row is locked so concurrent
// requests cannot exceed the cap or register for a deactivated account; a
// deactivated or deleted account returns pgx.ErrNoRows.
func (s *MobileDevicesStore) Register(ctx context.Context, arg db.UpsertMobileDeviceParams) (MobileDevice, error) {
	d := s.db.DB(ctx)
	tx, err := d.Begin(ctx)
	if err != nil {
		return MobileDevice{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := d.Queries.WithTx(tx)
	if _, err := q.LockUserForMobileDevices(ctx, arg.UserID); err != nil {
		return MobileDevice{}, err
	}
	n, err := q.CountMobileDevicesForOtherTokens(ctx, db.CountMobileDevicesForOtherTokensParams{UserID: arg.UserID, DeviceToken: arg.DeviceToken})
	if err != nil {
		return MobileDevice{}, err
	}
	if n >= MaxMobileDevices {
		return MobileDevice{}, ErrTooManyMobileDevices
	}
	row, err := q.UpsertMobileDevice(ctx, arg)
	if err != nil {
		return MobileDevice{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MobileDevice{}, err
	}
	return mobileDevice(db.ListMobileDevicesForUserRow(row)), nil
}

// List returns the user's devices, most recently seen first.
func (s *MobileDevicesStore) List(ctx context.Context, userID string) ([]MobileDevice, error) {
	rows, err := s.db.DB(ctx).Queries.ListMobileDevicesForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]MobileDevice, len(rows))
	for i, r := range rows {
		out[i] = mobileDevice(r)
	}
	return out, nil
}

// Delete removes one of the user's own devices, reporting whether it existed.
func (s *MobileDevicesStore) Delete(ctx context.Context, id, userID string) (bool, error) {
	n, err := s.db.DB(ctx).Queries.DeleteMobileDeviceForUser(ctx, db.DeleteMobileDeviceForUserParams{ID: id, UserID: userID})
	return n > 0, err
}

func mobileDevice(r db.ListMobileDevicesForUserRow) MobileDevice {
	return MobileDevice{
		ID:              r.ID,
		Platform:        r.Platform,
		ApnsEnvironment: r.ApnsEnvironment,
		BundleID:        r.BundleID,
		Name:            r.Name,
		CreatedAt:       r.CreatedAt.Time,
		LastSeenAt:      r.LastSeenAt.Time,
	}
}
