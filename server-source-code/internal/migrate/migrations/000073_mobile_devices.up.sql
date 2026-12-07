-- iPhone, iPad and Apple Watch apps register here for push notifications.
-- An apple_push notification destination sends to every device registered
-- under its bundle ID. A device token belongs to one install, so signing in
-- as someone else on the same phone moves the row to that user. Each row
-- belongs to the API token that registered it: revoking the token, or an
-- account change that revokes every token, stops the pushes too.
CREATE TABLE IF NOT EXISTS mobile_devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    api_token_id TEXT NOT NULL REFERENCES user_api_tokens(id) ON DELETE CASCADE,
    device_token TEXT NOT NULL UNIQUE,
    platform TEXT NOT NULL CHECK (platform IN ('ios', 'ipados', 'watchos')),
    apns_environment TEXT NOT NULL CHECK (apns_environment IN ('sandbox', 'production')),
    bundle_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_mobile_devices_user ON mobile_devices (user_id);
CREATE INDEX IF NOT EXISTS idx_mobile_devices_bundle ON mobile_devices (bundle_id);
