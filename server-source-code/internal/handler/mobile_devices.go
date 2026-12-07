package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/apns"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MobileDevicesHandler lets the PatchMon Apple apps register for push.
type MobileDevicesHandler struct {
	devices *store.MobileDevicesStore
	log     *slog.Logger
}

// NewMobileDevicesHandler creates a mobile devices handler.
func NewMobileDevicesHandler(devices *store.MobileDevicesStore, log *slog.Logger) *MobileDevicesHandler {
	return &MobileDevicesHandler{devices: devices, log: log}
}

func (h *MobileDevicesHandler) logError(msg string, err error, userID string) {
	if h.log != nil {
		h.log.Error(msg, "error", err, "user_id", userID)
	}
}

// Register handles POST /mobile/devices. Only an API token may register, since
// the device is tied to it: revoking the token stops the pushes.
func (h *MobileDevicesHandler) Register(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	tokenID, ok := middleware.ApiTokenID(r.Context())
	if !ok {
		Error(w, http.StatusForbidden, "Devices register with the API token the app signed in with")
		return
	}
	var req struct {
		DeviceToken     string `json:"device_token"`
		Platform        string `json:"platform"`
		ApnsEnvironment string `json:"apns_environment"`
		BundleID        string `json:"bundle_id"`
		Name            string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	token := strings.ToLower(strings.TrimSpace(req.DeviceToken))
	if !apns.ValidDeviceToken(token) {
		Error(w, http.StatusBadRequest, "device_token must be the hex push token from Apple")
		return
	}
	switch req.Platform {
	case "ios", "ipados", "watchos":
	default:
		Error(w, http.StatusBadRequest, "platform must be ios, ipados or watchos")
		return
	}
	if req.ApnsEnvironment != apns.EnvSandbox && req.ApnsEnvironment != apns.EnvProduction {
		Error(w, http.StatusBadRequest, "apns_environment must be sandbox or production")
		return
	}
	if !apns.ValidBundleID(req.BundleID) {
		Error(w, http.StatusBadRequest, "bundle_id is not a valid bundle ID")
		return
	}
	name := strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(name) > 100 || strings.ContainsRune(name, 0) || !utf8.ValidString(name) {
		Error(w, http.StatusBadRequest, "name must be at most 100 characters")
		return
	}

	dev, err := h.devices.Register(r.Context(), db.UpsertMobileDeviceParams{
		ID:              uuid.New().String(),
		UserID:          userID,
		ApiTokenID:      tokenID,
		DeviceToken:     token,
		Platform:        req.Platform,
		ApnsEnvironment: req.ApnsEnvironment,
		BundleID:        req.BundleID,
		Name:            name,
	})
	switch {
	case errors.Is(err, store.ErrTooManyMobileDevices):
		Error(w, http.StatusConflict, "You have reached the limit of 20 devices. Remove one first.")
	case errors.Is(err, pgx.ErrNoRows):
		Error(w, http.StatusForbidden, "Access denied")
	case err != nil:
		h.logError("mobile device register failed", err, userID)
		Error(w, http.StatusInternalServerError, "Failed to register device")
	default:
		JSON(w, http.StatusOK, dev)
	}
}

// List handles GET /mobile/devices and returns the caller's devices.
func (h *MobileDevicesHandler) List(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	items, err := h.devices.List(r.Context(), userID)
	if err != nil {
		h.logError("mobile devices list failed", err, userID)
		Error(w, http.StatusInternalServerError, "Failed to list devices")
		return
	}
	JSON(w, http.StatusOK, items)
}

// Delete handles DELETE /mobile/devices/{id} for one of the caller's devices.
func (h *MobileDevicesHandler) Delete(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	id := chi.URLParam(r, "id")
	if !isValidUUID(id) {
		Error(w, http.StatusNotFound, "Device not found")
		return
	}
	found, err := h.devices.Delete(r.Context(), id, userID)
	if err != nil {
		h.logError("mobile device delete failed", err, userID)
		Error(w, http.StatusInternalServerError, "Failed to remove device")
		return
	}
	if !found {
		Error(w, http.StatusNotFound, "Device not found")
		return
	}
	JSON(w, http.StatusOK, map[string]string{"message": "Device removed"})
}
