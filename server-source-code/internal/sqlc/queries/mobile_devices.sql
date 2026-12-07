-- name: LockUserForMobileDevices :one
SELECT id FROM users WHERE id = $1 AND is_active FOR UPDATE;

-- name: CountMobileDevicesForOtherTokens :one
SELECT COUNT(*) FROM mobile_devices WHERE user_id = $1 AND device_token <> $2;

-- name: UpsertMobileDevice :one
INSERT INTO mobile_devices (id, user_id, api_token_id, device_token, platform, apns_environment, bundle_id, name)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (device_token) DO UPDATE SET
    user_id = EXCLUDED.user_id,
    api_token_id = EXCLUDED.api_token_id,
    platform = EXCLUDED.platform,
    apns_environment = EXCLUDED.apns_environment,
    bundle_id = EXCLUDED.bundle_id,
    name = EXCLUDED.name,
    last_seen_at = NOW()
RETURNING id, platform, apns_environment, bundle_id, name, created_at, last_seen_at;

-- name: ListMobileDevicesForUser :many
SELECT id, platform, apns_environment, bundle_id, name, created_at, last_seen_at
FROM mobile_devices
WHERE user_id = $1
ORDER BY last_seen_at DESC;

-- name: DeleteMobileDeviceForUser :execrows
DELETE FROM mobile_devices WHERE id = $1 AND user_id = $2;

-- name: ListPushDevicesForBundle :many
-- Devices under the app's bundle ID or its watch app's, of active users whose role
-- and registering token (unexpired) both still grant can_view_hosts: alerts name
-- hosts. An empty user list means every user.
SELECT d.id, d.device_token, d.apns_environment, d.bundle_id
FROM mobile_devices d
JOIN users u ON u.id = d.user_id AND u.is_active
JOIN user_api_tokens t ON t.id = d.api_token_id AND (t.expires_at IS NULL OR t.expires_at > NOW())
    AND 'can_view_hosts' = ANY(t.scopes)
JOIN role_permissions rp ON rp.role = u.role AND rp.can_view_hosts
WHERE (d.bundle_id = sqlc.arg(bundle_id)::text OR d.bundle_id = sqlc.arg(bundle_id)::text || '.watchkitapp')
  AND (cardinality(sqlc.arg(user_ids)::text[]) = 0 OR d.user_id = ANY(sqlc.arg(user_ids)::text[]));

-- name: DeleteMobileDeviceByToken :exec
DELETE FROM mobile_devices WHERE device_token = $1;
