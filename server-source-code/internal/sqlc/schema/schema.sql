-- PatchMon database schema (mirrors Prisma schema)
-- Used by sqlc for type-safe query generation

-- role_permissions
CREATE TABLE IF NOT EXISTS role_permissions (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL UNIQUE,
    can_view_dashboard BOOLEAN NOT NULL DEFAULT true,
    can_view_hosts BOOLEAN NOT NULL DEFAULT true,
    can_manage_hosts BOOLEAN NOT NULL DEFAULT false,
    can_view_packages BOOLEAN NOT NULL DEFAULT true,
    can_manage_packages BOOLEAN NOT NULL DEFAULT false,
    can_view_users BOOLEAN NOT NULL DEFAULT false,
    can_manage_users BOOLEAN NOT NULL DEFAULT false,
    can_manage_superusers BOOLEAN NOT NULL DEFAULT false,
    can_view_reports BOOLEAN NOT NULL DEFAULT true,
    can_export_data BOOLEAN NOT NULL DEFAULT false,
    can_manage_settings BOOLEAN NOT NULL DEFAULT false,
    can_manage_notifications BOOLEAN NOT NULL DEFAULT false,
    can_view_notification_logs BOOLEAN NOT NULL DEFAULT false,
    can_manage_patching BOOLEAN NOT NULL DEFAULT false,
    can_manage_compliance BOOLEAN NOT NULL DEFAULT false,
    can_manage_docker BOOLEAN NOT NULL DEFAULT false,
    can_manage_alerts BOOLEAN NOT NULL DEFAULT false,
    can_manage_automation BOOLEAN NOT NULL DEFAULT false,
    can_use_remote_access BOOLEAN NOT NULL DEFAULT false,
    can_manage_billing BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- settings
CREATE TABLE IF NOT EXISTS settings (
    id TEXT PRIMARY KEY,
    server_url TEXT NOT NULL DEFAULT 'http://localhost:3001',
    server_protocol TEXT NOT NULL DEFAULT 'http',
    server_host TEXT NOT NULL DEFAULT 'localhost',
    server_port INTEGER NOT NULL DEFAULT 3001,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    update_interval INTEGER NOT NULL DEFAULT 60,
    auto_update BOOLEAN NOT NULL DEFAULT false,
    default_compliance_mode TEXT NOT NULL DEFAULT 'on-demand',
    compliance_scan_interval INTEGER NOT NULL DEFAULT 1440,
    package_cache_refresh_mode TEXT NOT NULL DEFAULT 'always',
    package_cache_refresh_max_age INTEGER NOT NULL DEFAULT 60,
    apt_disable_retries BOOLEAN NOT NULL DEFAULT true,
    github_repo_url TEXT NOT NULL DEFAULT 'https://github.com/PatchMon/PatchMon.git',
    ssh_key_path TEXT,
    repository_type TEXT NOT NULL DEFAULT 'public',
    last_update_check TIMESTAMP(3),
    latest_version TEXT,
    update_available BOOLEAN NOT NULL DEFAULT false,
    signup_enabled BOOLEAN NOT NULL DEFAULT false,
    default_user_role TEXT NOT NULL DEFAULT 'user',
    ignore_ssl_self_signed BOOLEAN NOT NULL DEFAULT false,
    logo_dark TEXT DEFAULT NULL,
    logo_light TEXT DEFAULT NULL,
    favicon TEXT DEFAULT NULL,
    logo_dark_data BYTEA,
    logo_light_data BYTEA,
    favicon_data BYTEA,
    logo_dark_content_type TEXT,
    logo_light_content_type TEXT,
    favicon_content_type TEXT,
    metrics_enabled BOOLEAN NOT NULL DEFAULT true,
    metrics_anonymous_id TEXT,
    metrics_last_sent TIMESTAMP(3),
    show_github_version_on_login BOOLEAN NOT NULL DEFAULT true,
    ai_enabled BOOLEAN NOT NULL DEFAULT false,
    ai_provider TEXT NOT NULL DEFAULT 'openrouter',
    ai_model TEXT,
    ai_api_key TEXT,
    alerts_enabled BOOLEAN NOT NULL DEFAULT true,
    discord_oauth_enabled BOOLEAN NOT NULL DEFAULT false,
    discord_client_id TEXT,
    discord_client_secret TEXT,
    discord_redirect_uri TEXT,
    discord_button_text TEXT DEFAULT 'Login with Discord',
    oidc_enabled BOOLEAN NOT NULL DEFAULT false,
    oidc_issuer_url TEXT,
    oidc_client_id TEXT,
    oidc_client_secret TEXT,
    oidc_redirect_uri TEXT,
    oidc_scopes TEXT,
    oidc_auto_create_users BOOLEAN NOT NULL DEFAULT false,
    oidc_default_role TEXT DEFAULT 'user',
    oidc_disable_local_auth BOOLEAN NOT NULL DEFAULT false,
    oidc_button_text TEXT DEFAULT 'Login with SSO',
    oidc_sync_roles BOOLEAN NOT NULL DEFAULT false,
    oidc_admin_group TEXT,
    oidc_superadmin_group TEXT,
    oidc_host_manager_group TEXT,
    oidc_readonly_group TEXT,
    oidc_user_group TEXT,
    oidc_enforce_https BOOLEAN NOT NULL DEFAULT true,
    oidc_trust_unverified_email BOOLEAN NOT NULL DEFAULT false,
    oidc_local_auth_fallback BOOLEAN NOT NULL DEFAULT false,
    max_login_attempts INTEGER,
    lockout_duration_minutes INTEGER,
    session_inactivity_timeout_minutes INTEGER,
    patch_run_stall_timeout_minutes INTEGER,
    agent_reports_retention_days INTEGER,
    tfa_max_remember_sessions INTEGER,
    password_min_length INTEGER,
    password_require_uppercase BOOLEAN,
    password_require_lowercase BOOLEAN,
    password_require_number BOOLEAN,
    password_require_special BOOLEAN,
    enable_hsts BOOLEAN,
    json_body_limit TEXT,
    agent_update_body_limit TEXT,
    compliance_body_limit TEXT,
    agent_ping_body_limit TEXT,
    db_transaction_long_timeout INTEGER,
    cors_origin TEXT,
    enable_logging BOOLEAN,
    log_level TEXT,
    timezone TEXT,
    jwt_expires_in TEXT,
    max_tfa_attempts INTEGER,
    tfa_lockout_duration_minutes INTEGER,
    tfa_remember_me_expires_in TEXT,
    trust_proxy BOOLEAN,
    rate_limit_window_ms INTEGER,
    rate_limit_max INTEGER,
    auth_rate_limit_window_ms INTEGER,
    auth_rate_limit_max INTEGER,
    agent_rate_limit_window_ms INTEGER,
    agent_rate_limit_max INTEGER,
    password_rate_limit_window_ms INTEGER,
    password_rate_limit_max INTEGER,
    auth_browser_session_cookies BOOLEAN,
    ai_base_url TEXT,
    ai_insights_enabled BOOLEAN NOT NULL DEFAULT false,
    ai_triage_enabled BOOLEAN NOT NULL DEFAULT true,
    ai_brief_enabled BOOLEAN NOT NULL DEFAULT true,
    ai_correlation_enabled BOOLEAN NOT NULL DEFAULT true,
    ai_review_enabled BOOLEAN NOT NULL DEFAULT true,
    ai_daily_token_budget INTEGER NOT NULL DEFAULT 200000,
    ai_accept_hints_enabled BOOLEAN NOT NULL DEFAULT false,
    ai_patch_priority_enabled BOOLEAN NOT NULL DEFAULT false,
    ai_config_explain_enabled BOOLEAN NOT NULL DEFAULT false,
    ai_incident_story_enabled BOOLEAN NOT NULL DEFAULT false,
    security_config_diffs_enabled BOOLEAN NOT NULL DEFAULT true,
    ai_security_ask_enabled BOOLEAN NOT NULL DEFAULT false,
    security_extra_config_paths JSONB NOT NULL DEFAULT '[]',
    security_ewma_alpha DOUBLE PRECISION NOT NULL DEFAULT 0.02 CHECK (security_ewma_alpha BETWEEN 0.005 AND 0.5),
    security_anomaly_sigmas DOUBLE PRECISION NOT NULL DEFAULT 3 CHECK (security_anomaly_sigmas BETWEEN 2 AND 6),
    security_band_elevated INTEGER NOT NULL DEFAULT 16,
    security_band_high INTEGER NOT NULL DEFAULT 40,
    security_band_critical INTEGER NOT NULL DEFAULT 70,
    security_risk_fire INTEGER NOT NULL DEFAULT 16,
    security_risk_clear INTEGER NOT NULL DEFAULT 12,
    security_interval_s INTEGER NOT NULL DEFAULT 300 CHECK (security_interval_s BETWEEN 60 AND 3600),
    ai_policy_level TEXT NOT NULL DEFAULT 'normal' CHECK (ai_policy_level IN ('strict', 'normal', 'permissive')),
    ai_command_allowlist JSONB NOT NULL DEFAULT '[]',
    security_history_days INTEGER NOT NULL DEFAULT 7 CONSTRAINT settings_security_history_days_check CHECK (security_history_days BETWEEN 1 AND 30),
    security_history_max INTEGER NOT NULL DEFAULT 500 CONSTRAINT settings_security_history_max_check CHECK (security_history_max BETWEEN 10 AND 2000),
    security_peer_ip_storage TEXT NOT NULL DEFAULT 'full' CONSTRAINT settings_security_peer_ip_storage_check CHECK (security_peer_ip_storage IN ('full', 'redacted')),
    CONSTRAINT settings_security_bands_check CHECK (1 <= security_band_elevated AND security_band_elevated < security_band_high
        AND security_band_high < security_band_critical AND security_band_critical <= 100),
    CONSTRAINT settings_security_risk_alert_check CHECK (1 <= security_risk_clear AND security_risk_clear < security_risk_fire AND security_risk_fire <= 100)
);

-- host_groups
CREATE TABLE IF NOT EXISTS host_groups (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    color TEXT DEFAULT '#3B82F6',
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- packages
CREATE TABLE IF NOT EXISTS packages (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    category TEXT,
    latest_version TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- repositories
CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    distribution TEXT NOT NULL,
    components TEXT NOT NULL,
    repo_type TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT true,
    is_secure BOOLEAN NOT NULL DEFAULT true,
    priority INTEGER,
    description TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    UNIQUE (url, distribution, components)
);

-- users
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    role TEXT NOT NULL DEFAULT 'admin',
    is_active BOOLEAN NOT NULL DEFAULT true,
    last_login TIMESTAMP(3),
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    tfa_backup_codes TEXT,
    tfa_enabled BOOLEAN NOT NULL DEFAULT false,
    tfa_secret TEXT,
    first_name TEXT,
    last_name TEXT,
    theme_preference TEXT DEFAULT 'dark',
    color_theme TEXT DEFAULT 'cyber_blue',
    ui_preferences JSONB,
    oidc_sub TEXT UNIQUE,
    oidc_provider TEXT,
    avatar_url TEXT,
    discord_id TEXT UNIQUE,
    discord_username TEXT,
    discord_avatar TEXT,
    discord_linked_at TIMESTAMP(3),
    newsletter_subscribed BOOLEAN NOT NULL DEFAULT false,
    newsletter_subscribed_at TIMESTAMP(3),
    tfa_enrolment_required BOOLEAN NOT NULL DEFAULT false,
    password_change_required BOOLEAN NOT NULL DEFAULT false,
    previous_password_hash TEXT
);

-- hosts
CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY,
    machine_id TEXT,
    friendly_name TEXT NOT NULL,
    ip TEXT,
    os_type TEXT NOT NULL,
    os_version TEXT NOT NULL,
    architecture TEXT,
    last_update TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    api_id TEXT NOT NULL UNIQUE,
    api_key TEXT NOT NULL UNIQUE,
    agent_version TEXT,
    auto_update BOOLEAN NOT NULL DEFAULT true,
    cpu_cores INTEGER,
    cpu_model TEXT,
    disk_details JSONB,
    dns_servers JSONB,
    gateway_ip TEXT,
    hostname TEXT,
    kernel_version TEXT,
    installed_kernel_version TEXT,
    load_average JSONB,
    network_interfaces JSONB,
    ram_installed DOUBLE PRECISION,
    selinux_status TEXT,
    swap_size DOUBLE PRECISION,
    system_uptime TEXT,
    boot_time TIMESTAMPTZ,
    notes TEXT,
    needs_reboot BOOLEAN DEFAULT false,
    reboot_reason TEXT,
    -- Set by trigger trg_hosts_needs_reboot_since (migration 000072): when
    -- needs_reboot last turned on, restarted after a reboot that left it on.
    needs_reboot_since TIMESTAMPTZ,
    patch_reboot_pending_boot_time TIMESTAMPTZ,
    docker_enabled BOOLEAN NOT NULL DEFAULT false,
    compliance_enabled BOOLEAN NOT NULL DEFAULT false,
    compliance_on_demand_only BOOLEAN NOT NULL DEFAULT true,
    compliance_openscap_enabled BOOLEAN NOT NULL DEFAULT true,
    compliance_docker_bench_enabled BOOLEAN NOT NULL DEFAULT false,
    compliance_scanner_status JSONB,
    compliance_scanner_updated_at TIMESTAMP(3),
    compliance_default_profile_id TEXT,
    host_down_alerts_enabled BOOLEAN,
    expected_platform TEXT,
    package_manager TEXT,
    primary_interface TEXT,
    awaiting_post_patch_report_run_id TEXT REFERENCES patch_runs(id) ON DELETE SET NULL,
    packages_hash TEXT,
    repos_hash TEXT,
    interfaces_hash TEXT,
    hostname_hash TEXT,
    docker_hash TEXT,
    compliance_hash TEXT,
    last_full_report_at TIMESTAMP(3),
    config_version TEXT,
    reported_host_id TEXT,
    enrolment_token_id TEXT REFERENCES auto_enrollment_tokens(id) ON DELETE SET NULL,
    credentials_reissued_at TIMESTAMP(3),
    identity_fingerprint TEXT,
    identity_prev_fingerprint TEXT,
    identity_fingerprint_changed_at TIMESTAMP(3),
    identity_conflict_at TIMESTAMP(3),
    enrolment_machine_id TEXT,
    security_enabled BOOLEAN NOT NULL DEFAULT false,
    security_collectors JSONB NOT NULL DEFAULT '{}',
    security_extra_paths JSONB NOT NULL DEFAULT '[]',
    security_interval_s INTEGER CHECK (security_interval_s IS NULL OR security_interval_s BETWEEN 60 AND 3600)
);

CREATE INDEX IF NOT EXISTS idx_hosts_machine_id
    ON hosts (machine_id);

CREATE INDEX IF NOT EXISTS idx_hosts_enrolment_token_id
    ON hosts (enrolment_token_id) WHERE enrolment_token_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_hosts_enrolment_machine_id_norm
    ON hosts (lower(replace(enrolment_machine_id, '-', ''))) WHERE enrolment_machine_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_hosts_machine_id_norm
    ON hosts (lower(replace(machine_id, '-', '')));

-- dashboard_preferences
CREATE TABLE IF NOT EXISTS dashboard_preferences (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    card_id TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    "order" INTEGER NOT NULL DEFAULT 0,
    col_span INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    UNIQUE(user_id, card_id)
);

-- dashboard_layout
CREATE TABLE IF NOT EXISTS dashboard_layout (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    stats_columns INTEGER NOT NULL DEFAULT 5,
    charts_columns INTEGER NOT NULL DEFAULT 3,
    updated_at TIMESTAMP(3) NOT NULL
);

-- host_pending_config
CREATE TABLE IF NOT EXISTS host_pending_config (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    docker_enabled BOOLEAN,
    compliance_enabled BOOLEAN,
    compliance_on_demand_only BOOLEAN,
    compliance_openscap_enabled BOOLEAN,
    compliance_docker_bench_enabled BOOLEAN,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- host_group_memberships
CREATE TABLE IF NOT EXISTS host_group_memberships (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    host_group_id TEXT NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host_id, host_group_id)
);

-- host_packages
CREATE TABLE IF NOT EXISTS host_packages (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
    current_version TEXT NOT NULL,
    available_version TEXT,
    needs_update BOOLEAN NOT NULL DEFAULT false,
    is_security_update BOOLEAN NOT NULL DEFAULT false,
    last_checked TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- WUA (Windows Update Agent) metadata — populated for Category='Windows Update' entries only
    wua_guid            TEXT,
    wua_kb              TEXT,
    wua_severity        TEXT,
    wua_categories      JSONB,
    wua_description     TEXT,
    wua_support_url     TEXT,
    wua_revision_number INTEGER,
    wua_date_installed  TIMESTAMP(3),
    source_repository_id TEXT REFERENCES repositories(id) ON DELETE SET NULL,
    winget_id TEXT,
    winget_pinned BOOLEAN,
    winget_store_app BOOLEAN,
    wua_browse_only BOOLEAN,
    wua_update_type TEXT,
    UNIQUE(host_id, package_id)
);

-- host_repositories
CREATE TABLE IF NOT EXISTS host_repositories (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    repository_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    last_checked TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host_id, repository_id)
);

-- update_history
CREATE TABLE IF NOT EXISTS update_history (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    packages_count INTEGER NOT NULL,
    security_count INTEGER NOT NULL,
    total_packages INTEGER,
    payload_size_kb DOUBLE PRECISION,
    execution_time DOUBLE PRECISION,
    timestamp TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'success',
    error_message TEXT,
    report_type TEXT NOT NULL DEFAULT 'full',
    sections_sent TEXT[] NOT NULL DEFAULT '{}',
    sections_unchanged TEXT[] NOT NULL DEFAULT '{}',
    agent_execution_ms INTEGER
);
-- The composite index serves the per-host Agent Activity feed. The retention
-- sweep uses idx_update_history_timestamp (created by the v1.5.0 init
-- migration) — do not add a second (timestamp) index here, update_history is
-- written on every ping and duplicate indexes cost write throughput.
CREATE INDEX IF NOT EXISTS idx_update_history_host_id_timestamp
    ON update_history (host_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_update_history_timestamp
    ON update_history (timestamp);

-- system_statistics
CREATE TABLE IF NOT EXISTS system_statistics (
    id TEXT PRIMARY KEY,
    unique_packages_count INTEGER NOT NULL,
    unique_security_count INTEGER NOT NULL,
    total_packages INTEGER NOT NULL,
    total_hosts INTEGER NOT NULL,
    hosts_needing_updates INTEGER NOT NULL,
    timestamp TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- user_sessions
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token TEXT NOT NULL UNIQUE,
    access_token_hash TEXT,
    ip_address TEXT,
    user_agent TEXT,
    device_fingerprint TEXT,
    device_id TEXT,
    last_activity TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP(3) NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_revoked BOOLEAN NOT NULL DEFAULT false,
    tfa_remember_me BOOLEAN NOT NULL DEFAULT false,
    tfa_bypass_until TIMESTAMP(3),
    login_count INTEGER NOT NULL DEFAULT 1,
    last_login_ip TEXT
);

-- user_trusted_devices: MFA "remember this device" trust tokens.
-- Decoupled from user_sessions. Server stores SHA-256(raw_token); raw token lives
-- only in the HttpOnly patchmon_device_trust cookie.
CREATE TABLE IF NOT EXISTS user_trusted_devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device_id TEXT,
    user_agent TEXT,
    ip_address TEXT,
    label TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP(3) NOT NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT false
);

-- user_api_tokens: user-owned long-lived API tokens for automation/scripting.
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS user_api_tokens_user_id_idx ON user_api_tokens(user_id);

-- auto_enrollment_tokens
CREATE TABLE IF NOT EXISTS auto_enrollment_tokens (
    id TEXT PRIMARY KEY,
    token_name TEXT NOT NULL,
    token_key TEXT NOT NULL UNIQUE,
    token_secret TEXT NOT NULL,
    created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    is_active BOOLEAN NOT NULL DEFAULT true,
    allowed_ip_ranges TEXT[] NOT NULL,
    max_hosts_per_day INTEGER NOT NULL DEFAULT 100,
    hosts_created_today INTEGER NOT NULL DEFAULT 0,
    last_reset_date DATE NOT NULL DEFAULT CURRENT_DATE,
    default_host_group_id TEXT REFERENCES host_groups(id) ON DELETE SET NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    last_used_at TIMESTAMP(3),
    expires_at TIMESTAMP(3),
    metadata JSONB,
    scopes JSONB
);

-- docker_images
CREATE TABLE IF NOT EXISTS docker_images (
    id TEXT PRIMARY KEY,
    repository TEXT NOT NULL,
    tag TEXT NOT NULL DEFAULT 'latest',
    image_id TEXT NOT NULL,
    digest TEXT,
    size_bytes BIGINT,
    source TEXT NOT NULL DEFAULT 'docker-hub',
    created_at TIMESTAMP(3) NOT NULL,
    last_pulled TIMESTAMP(3),
    last_checked TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    UNIQUE(repository, tag, image_id)
);

-- docker_containers
CREATE TABLE IF NOT EXISTS docker_containers (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    container_id TEXT NOT NULL,
    name TEXT NOT NULL,
    image_id TEXT REFERENCES docker_images(id) ON DELETE SET NULL,
    image_name TEXT NOT NULL,
    image_tag TEXT NOT NULL DEFAULT 'latest',
    status TEXT NOT NULL,
    state TEXT,
    ports JSONB,
    labels JSONB,
    created_at TIMESTAMP(3) NOT NULL,
    started_at TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL,
    last_checked TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    image_stale BOOLEAN NOT NULL DEFAULT false,
    restart_count INTEGER NOT NULL DEFAULT 0,
    image_digest TEXT,
    -- restart_count at the start of the current 30-minute window, and the
    -- restarts seen in the window before it (container restart alerts).
    restart_baseline INTEGER NOT NULL DEFAULT 0,
    restart_window_start TIMESTAMP(3),
    restart_prev_window_restarts INTEGER NOT NULL DEFAULT 0,
    UNIQUE(host_id, container_id)
);

-- docker_host_images
CREATE TABLE IF NOT EXISTS docker_host_images (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    image_id TEXT NOT NULL REFERENCES docker_images(id) ON DELETE CASCADE,
    last_seen TIMESTAMP(3) NOT NULL,
    PRIMARY KEY(host_id, image_id)
);

-- docker_image_checks
CREATE TABLE IF NOT EXISTS docker_image_checks (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    image_id TEXT NOT NULL REFERENCES docker_images(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    local_digest TEXT,
    remote_digest TEXT,
    registry TEXT,
    reason TEXT,
    checked_at TIMESTAMP(3) NOT NULL,
    first_seen_update_at TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL,
    UNIQUE(host_id, image_id)
);

-- docker_image_updates
CREATE TABLE IF NOT EXISTS docker_image_updates (
    id TEXT PRIMARY KEY,
    image_id TEXT NOT NULL REFERENCES docker_images(id) ON DELETE CASCADE,
    current_tag TEXT NOT NULL,
    available_tag TEXT NOT NULL,
    is_security_update BOOLEAN NOT NULL DEFAULT false,
    severity TEXT,
    changelog_url TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    UNIQUE(image_id, available_tag)
);

-- docker_volumes
CREATE TABLE IF NOT EXISTS docker_volumes (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    volume_id TEXT NOT NULL,
    name TEXT NOT NULL,
    driver TEXT NOT NULL,
    mountpoint TEXT,
    renderer TEXT,
    scope TEXT NOT NULL DEFAULT 'local',
    labels JSONB,
    options JSONB,
    size_bytes BIGINT,
    ref_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) NOT NULL,
    updated_at TIMESTAMP(3) NOT NULL,
    last_checked TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host_id, volume_id)
);

-- docker_networks
CREATE TABLE IF NOT EXISTS docker_networks (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    network_id TEXT NOT NULL,
    name TEXT NOT NULL,
    driver TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'local',
    ipv6_enabled BOOLEAN NOT NULL DEFAULT false,
    internal BOOLEAN NOT NULL DEFAULT false,
    attachable BOOLEAN NOT NULL DEFAULT true,
    ingress BOOLEAN NOT NULL DEFAULT false,
    config_only BOOLEAN NOT NULL DEFAULT false,
    labels JSONB,
    ipam JSONB,
    container_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL,
    last_checked TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host_id, network_id)
);

-- job_history
CREATE TABLE IF NOT EXISTS job_history (
    id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    queue_name TEXT NOT NULL,
    job_name TEXT NOT NULL,
    host_id TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    api_id TEXT,
    status TEXT NOT NULL,
    attempt_number INTEGER NOT NULL DEFAULT 1,
    error_message TEXT,
    output JSONB,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    completed_at TIMESTAMP(3)
);
CREATE INDEX IF NOT EXISTS idx_job_history_host_id_created_at
    ON job_history (host_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_job_history_job_id_created_at
    ON job_history (job_id, created_at DESC);

-- release_notes_acceptances
CREATE TABLE IF NOT EXISTS release_notes_acceptances (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    accepted_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, version)
);

-- install_state
CREATE TABLE IF NOT EXISTS install_state (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    setup_completed_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- audit_logs
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    event TEXT NOT NULL,
    user_id TEXT,
    target_user_id TEXT,
    ip_address TEXT,
    user_agent TEXT,
    request_id TEXT,
    details TEXT,
    success BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- compliance_profiles
CREATE TABLE IF NOT EXISTS compliance_profiles (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    name TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL,
    os_family TEXT,
    version TEXT,
    description TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- compliance_scans
CREATE TABLE IF NOT EXISTS compliance_scans (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    profile_id TEXT NOT NULL REFERENCES compliance_profiles(id) ON DELETE CASCADE,
    started_at TIMESTAMP(3) NOT NULL,
    completed_at TIMESTAMP(3),
    status TEXT NOT NULL,
    total_rules INTEGER NOT NULL DEFAULT 0,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    warnings INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    not_applicable INTEGER NOT NULL DEFAULT 0,
    score DOUBLE PRECISION,
    error_message TEXT,
    raw_output TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- Only one completed scan per host+profile at a time (newer replaces older)
CREATE UNIQUE INDEX IF NOT EXISTS idx_compliance_scans_host_profile_completed
ON compliance_scans (host_id, profile_id)
WHERE status = 'completed';

-- Serves the stalled-scan sweep and its matching read paths (ListActiveComplianceScans,
-- ListStalledComplianceScansWithDetails). Predicate mirrors those queries' WHERE clause
-- exactly so the partial index is provably usable; see migration 000046.
CREATE INDEX IF NOT EXISTS idx_compliance_scans_stalled
ON compliance_scans (started_at)
WHERE status = 'running' OR (completed_at IS NULL AND status != 'failed');

-- compliance_rules
CREATE TABLE IF NOT EXISTS compliance_rules (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    profile_id TEXT NOT NULL REFERENCES compliance_profiles(id) ON DELETE CASCADE,
    rule_ref TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    rationale TEXT,
    severity TEXT,
    section TEXT,
    remediation TEXT,
    UNIQUE(profile_id, rule_ref)
);

-- compliance_results
CREATE TABLE IF NOT EXISTS compliance_results (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    scan_id TEXT NOT NULL REFERENCES compliance_scans(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL REFERENCES compliance_rules(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    finding TEXT,
    actual TEXT,
    expected TEXT,
    remediation TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(scan_id, rule_id)
);

-- alerts
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    metadata JSONB,
    is_active BOOLEAN NOT NULL DEFAULT true,
    assigned_to_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    resolved_at TIMESTAMP(3),
    resolved_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_type_active ON alerts (type) WHERE is_active;

-- alert_history
CREATE TABLE IF NOT EXISTS alert_history (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    metadata JSONB,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- alert_actions
CREATE TABLE IF NOT EXISTS alert_actions (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    name TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    description TEXT,
    is_state_action BOOLEAN NOT NULL DEFAULT false,
    severity_override TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- patch_policies
CREATE TABLE IF NOT EXISTS patch_policies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    patch_delay_type TEXT NOT NULL,
    delay_minutes INTEGER,
    fixed_time_utc TEXT,
    timezone TEXT,
    auto_reboot BOOLEAN NOT NULL DEFAULT false,
    auto_patch_enabled BOOLEAN NOT NULL DEFAULT false,
    auto_patch_days TEXT,
    auto_patch_time TEXT,
    auto_patch_stagger_minutes INTEGER NOT NULL DEFAULT 10,
    auto_patch_last_slot TIMESTAMP(3),
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- auto_patch_hosts
CREATE TABLE IF NOT EXISTS auto_patch_hosts (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    enabled_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP(3) NOT NULL
);

-- host security watchdog (000067)
CREATE TABLE IF NOT EXISTS host_security_salts (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    salt_id TEXT NOT NULL,
    salt BYTEA NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS host_security_reports (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    collected_at TIMESTAMP(3) NOT NULL,
    received_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    schema_version INTEGER NOT NULL,
    salt_id TEXT,
    coverage_ok INTEGER NOT NULL DEFAULT 0,
    coverage_total INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER,
    posture TEXT NOT NULL,
    factors JSONB NOT NULL DEFAULT '[]',
    collector_status JSONB NOT NULL DEFAULT '{}',
    metrics JSONB NOT NULL DEFAULT '{}',
    collector_reasons JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_host_security_reports_host_collected ON host_security_reports (host_id, collected_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_reports_received ON host_security_reports (received_at);

-- phase: learning (< 10 samples), calibrating (10-50), learned (> 50).
CREATE TABLE IF NOT EXISTS host_security_state (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    last_report_at TIMESTAMP(3),
    sample_count INTEGER NOT NULL DEFAULT 0,
    phase TEXT NOT NULL DEFAULT 'learning',
    risk_score INTEGER,
    posture TEXT NOT NULL DEFAULT 'LEARNING',
    risk_high_since TIMESTAMP(3),
    below_clear_count INTEGER NOT NULL DEFAULT 0,
    accepted_hashes JSONB NOT NULL DEFAULT '{}',
    expected_salt_id TEXT,
    last_factors JSONB NOT NULL DEFAULT '[]',
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    latest_detail JSONB,
    listener_failures INTEGER NOT NULL DEFAULT 0,
    listener_misses JSONB NOT NULL DEFAULT '{}',
    anomaly_state JSONB NOT NULL DEFAULT '{}'
);

-- Welford (n <= 50) then EWMA running statistics per numeric metric.
CREATE TABLE IF NOT EXISTS host_security_baselines (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    metric TEXT NOT NULL,
    n INTEGER NOT NULL DEFAULT 0,
    mean DOUBLE PRECISION NOT NULL DEFAULT 0,
    m2 DOUBLE PRECISION NOT NULL DEFAULT 0,
    ewma_mean DOUBLE PRECISION NOT NULL DEFAULT 0,
    ewma_var DOUBLE PRECISION NOT NULL DEFAULT 0,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, metric)
);

-- Known-good set members. kind: listener, config, process, ip, user,
-- outbound, ssh_key, unit, module, setuid, mac_denial.
-- source: learned (auto, only while calibrating), accepted, pinned.
CREATE TABLE IF NOT EXISTS host_security_baseline_keys (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user', 'outbound', 'ssh_key', 'unit', 'module', 'setuid', 'mac_denial')),
    key TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'learned' CHECK (source IN ('learned', 'accepted', 'pinned')),
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    accepted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (host_id, kind, key)
);

-- One open event per (host, condition_key); a repeat bumps count/last_seen.
-- Event ids are what AI output must cite.
CREATE TABLE IF NOT EXISTS host_security_events (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    condition_key TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}',
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    count INTEGER NOT NULL DEFAULT 1,
    resolved_at TIMESTAMP(3)
);
CREATE INDEX IF NOT EXISTS idx_host_security_events_host_last ON host_security_events (host_id, last_seen DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_host_security_events_open ON host_security_events (host_id, condition_key) WHERE resolved_at IS NULL;

CREATE TABLE IF NOT EXISTS host_security_hourly (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    hour TIMESTAMP(3) NOT NULL,
    max_risk INTEGER NOT NULL DEFAULT 0,
    risk_sum INTEGER NOT NULL DEFAULT 0,
    reports INTEGER NOT NULL DEFAULT 0,
    auth_failures INTEGER NOT NULL DEFAULT 0,
    events INTEGER NOT NULL DEFAULT 0,
    coverage_ok INTEGER NOT NULL DEFAULT 0,
    coverage_total INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, hour)
);
CREATE INDEX IF NOT EXISTS idx_host_security_hourly_hour ON host_security_hourly (hour);

-- One row per address and host that saw failed logins from it (30-day TTL).
CREATE TABLE IF NOT EXISTS host_security_attack_ips (
    ip TEXT NOT NULL,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    failures BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, host_id)
);
CREATE INDEX IF NOT EXISTS idx_host_security_attack_ips_last ON host_security_attack_ips (last_seen);

-- The same indicator seen on two or more hosts within 30 minutes.
CREATE TABLE IF NOT EXISTS security_incidents (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('source_ip', 'tmp_program', 'config_change', 'listener', 'ssh_key', 'setuid', 'perm_change')),
    indicator TEXT NOT NULL,
    host_ids TEXT[] NOT NULL DEFAULT '{}',
    event_ids TEXT[] NOT NULL DEFAULT '{}',
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    resolved_at TIMESTAMP(3),
    ai_title TEXT,
    ai_summary TEXT,
    ai_run_id TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_security_incidents_open ON security_incidents (kind, indicator) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_security_incidents_last ON security_incidents (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_events_open_last ON host_security_events (last_seen) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_security_incidents_unnamed ON security_incidents (last_seen DESC) WHERE ai_run_id IS NULL;

-- One row per AI Insights call (see 000071).
CREATE TABLE IF NOT EXISTS ai_runs (
    id TEXT PRIMARY KEY,
    feature TEXT NOT NULL CHECK (feature IN ('triage', 'brief', 'correlation', 'review', 'accept_hint', 'patch_priority', 'config_explain', 'incident_story', 'security_ask')),
    status TEXT NOT NULL CHECK (status IN ('ok', 'dropped', 'failed', 'budget', 'disabled')),
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    subject_type TEXT,
    subject_id TEXT,
    output JSONB,
    error TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    input_digest TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ai_runs_subject ON ai_runs (feature, subject_type, subject_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_runs_created ON ai_runs (created_at);

-- Nightly anomaly review observations; never alerts.
CREATE TABLE IF NOT EXISTS security_ai_reviews (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES ai_runs(id) ON DELETE CASCADE,
    observation TEXT NOT NULL,
    cited_ids TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    dismissed_at TIMESTAMP(3),
    dismissed_by TEXT REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_security_ai_reviews_open ON security_ai_reviews (created_at DESC) WHERE dismissed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_security_ai_reviews_host ON security_ai_reviews (host_id, created_at DESC);

-- patch_policy_assignments
CREATE TABLE IF NOT EXISTS patch_policy_assignments (
    id TEXT PRIMARY KEY,
    patch_policy_id TEXT NOT NULL REFERENCES patch_policies(id) ON DELETE CASCADE,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- patch_policy_exclusions
CREATE TABLE IF NOT EXISTS patch_policy_exclusions (
    id TEXT PRIMARY KEY,
    patch_policy_id TEXT NOT NULL REFERENCES patch_policies(id) ON DELETE CASCADE,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- patch_runs
CREATE TABLE IF NOT EXISTS patch_runs (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    job_id TEXT NOT NULL,
    patch_type TEXT NOT NULL,
    package_name TEXT,
    package_names JSONB,
    status TEXT NOT NULL,
    shell_output TEXT NOT NULL DEFAULT '',
    error_message TEXT,
    started_at TIMESTAMP(3),
    completed_at TIMESTAMP(3),
    scheduled_at TIMESTAMP(3),
    triggered_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    approved_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    dry_run BOOLEAN NOT NULL DEFAULT false,
    packages_affected JSONB,
    policy_id TEXT REFERENCES patch_policies(id) ON DELETE SET NULL,
    policy_name TEXT,
    policy_snapshot JSONB,
    validation_run_id TEXT REFERENCES patch_runs(id) ON DELETE SET NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL,
    reboot_required BOOLEAN,
    windows_include_updates BOOLEAN,
    windows_include_apps BOOLEAN
);

CREATE UNIQUE INDEX IF NOT EXISTS patch_runs_one_active_per_host
    ON patch_runs (host_id)
    WHERE status IN ('queued', 'pending_validation', 'running');

-- patch_run_items
CREATE TABLE IF NOT EXISTS patch_run_items (
    id TEXT PRIMARY KEY,
    patch_run_id TEXT NOT NULL REFERENCES patch_runs(id) ON DELETE CASCADE,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('wua', 'winget')),
    identifier TEXT NOT NULL,
    revision_number INTEGER,
    title TEXT NOT NULL,
    kb TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'would_install', 'not_applicable', 'installed',
        'installed_with_errors', 'installed_pending_reboot', 'already_installed', 'failed', 'aborted', 'skipped')),
    result_code INTEGER,
    hresult TEXT,
    exit_code BIGINT,
    reboot_required BOOLEAN NOT NULL DEFAULT false,
    download_bytes BIGINT,
    message TEXT,
    started_at TIMESTAMP(3),
    completed_at TIMESTAMP(3),
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (patch_run_id, kind, identifier)
);
CREATE INDEX IF NOT EXISTS idx_patch_run_items_host_identifier ON patch_run_items (host_id, identifier);

-- alert_config
CREATE TABLE IF NOT EXISTS alert_config (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    alert_type TEXT NOT NULL UNIQUE,
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    default_severity TEXT NOT NULL DEFAULT 'informational',
    auto_assign_enabled BOOLEAN NOT NULL DEFAULT false,
    auto_assign_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    auto_assign_rule TEXT,
    auto_assign_conditions JSONB,
    retention_days INTEGER,
    auto_resolve_after_days INTEGER,
    cleanup_resolved_only BOOLEAN NOT NULL DEFAULT true,
    notification_enabled BOOLEAN NOT NULL DEFAULT true,
    escalation_enabled BOOLEAN NOT NULL DEFAULT false,
    escalation_after_hours INTEGER,
    alert_delay_seconds INTEGER,
    metadata JSONB,
    category TEXT NOT NULL DEFAULT 'general',
    check_interval_minutes INTEGER,
    reminder_interval_hours INTEGER,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL
);

-- notification_destinations
CREATE TABLE IF NOT EXISTS notification_destinations (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    channel_type TEXT NOT NULL,
    display_name TEXT NOT NULL,
    config_encrypted TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- notification_routes
CREATE TABLE IF NOT EXISTS notification_routes (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    destination_id TEXT NOT NULL REFERENCES notification_destinations(id) ON DELETE CASCADE,
    event_types JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    min_severity TEXT NOT NULL DEFAULT 'informational',
    host_group_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    host_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    match_rules JSONB,
    enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- notification_delivery_log
CREATE TABLE IF NOT EXISTS notification_delivery_log (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    event_fingerprint TEXT NOT NULL,
    reference_type TEXT NOT NULL DEFAULT '',
    reference_id TEXT NOT NULL DEFAULT '',
    destination_id TEXT NOT NULL REFERENCES notification_destinations(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    error_message TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    provider_message_id TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- scheduled_reports
CREATE TABLE IF NOT EXISTS scheduled_reports (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    name TEXT NOT NULL,
    cron_expr TEXT NOT NULL DEFAULT '0 8 * * *',
    enabled BOOLEAN NOT NULL DEFAULT true,
    definition JSONB NOT NULL DEFAULT '{}'::jsonb,
    destination_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    next_run_at TIMESTAMP(3),
    last_run_at TIMESTAMP(3),
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- scheduled_report_runs
CREATE TABLE IF NOT EXISTS scheduled_report_runs (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    scheduled_report_id TEXT NOT NULL REFERENCES scheduled_reports(id) ON DELETE CASCADE,
    run_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL,
    error_message TEXT,
    summary_hash TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- mv_package_stats — materialised view of per-package install / update /
-- security counters. Refreshed CONCURRENTLY by the asynq scheduler every
-- couple of minutes (see TypePackageStatsRefresh). Declared here so sqlc
-- can resolve column references in queries that join against it; the
-- authoritative definition lives in
-- migrations/000041_v2-1-0_release.up.sql.
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_package_stats AS
SELECT
    hp.package_id,
    COUNT(*)::int                                                                  AS total_installs,
    COUNT(*) FILTER (WHERE hp.needs_update)::int                                   AS updates_needed,
    COUNT(*) FILTER (WHERE hp.needs_update AND hp.is_security_update)::int         AS security_updates
FROM host_packages hp
GROUP BY hp.package_id;
CREATE UNIQUE INDEX IF NOT EXISTS mv_package_stats_pkey ON mv_package_stats (package_id);

-- Host health checks (migration 000072).

-- When each pending update was first seen on a host (patch SLA).
CREATE TABLE IF NOT EXISTS host_package_pending_since (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
    is_security BOOLEAN NOT NULL DEFAULT false,
    first_seen_pending TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, package_id)
);
CREATE INDEX IF NOT EXISTS idx_host_package_pending_since_security
    ON host_package_pending_since (host_id, first_seen_pending) WHERE is_security;

-- Disk use per mount, at most one row per hour (disk fill forecast).
CREATE TABLE IF NOT EXISTS host_disk_samples (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    mountpoint TEXT NOT NULL,
    sampled_at TIMESTAMPTZ NOT NULL,
    total_bytes BIGINT NOT NULL,
    used_bytes BIGINT NOT NULL,
    PRIMARY KEY (host_id, mountpoint, sampled_at)
);
CREATE INDEX IF NOT EXISTS idx_host_disk_samples_sampled_at ON host_disk_samples (sampled_at);

-- Compliance scores over time (compliance regression).
CREATE TABLE IF NOT EXISTS compliance_score_history (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    profile_id TEXT NOT NULL REFERENCES compliance_profiles(id) ON DELETE CASCADE,
    scan_id TEXT,
    score DOUBLE PRECISION NOT NULL,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    total_rules INTEGER NOT NULL DEFAULT 0,
    completed_at TIMESTAMP(3) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_compliance_score_history_host_profile
    ON compliance_score_history (host_id, profile_id, completed_at DESC);

-- Current sha256 of each config file the watchdog reads (group drift).
CREATE TABLE IF NOT EXISTS host_security_configs (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, path)
);

-- Latest listening set per host (000078).
CREATE TABLE IF NOT EXISTS host_security_listeners (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    proto TEXT NOT NULL,
    addr TEXT NOT NULL,
    port INTEGER NOT NULL,
    proc TEXT NOT NULL DEFAULT '',
    pkg TEXT NOT NULL DEFAULT '',
    lib_pkgs TEXT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, proto, addr, port)
);
CREATE INDEX IF NOT EXISTS idx_host_security_listeners_port ON host_security_listeners (host_id, port);
CREATE INDEX IF NOT EXISTS idx_host_security_listeners_pkg ON host_security_listeners (pkg) WHERE pkg <> '';
CREATE INDEX IF NOT EXISTS idx_host_security_listeners_libs ON host_security_listeners USING GIN (lib_pkgs);

-- Outbound destinations per program, kept 30 days (000078).
CREATE TABLE IF NOT EXISTS host_security_peers (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    exe TEXT NOT NULL,
    comm TEXT NOT NULL,
    raddr TEXT NOT NULL,
    rport INTEGER NOT NULL,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, exe, raddr, rport)
);
CREATE INDEX IF NOT EXISTS idx_host_security_peers_raddr ON host_security_peers (host_id, raddr);
CREATE INDEX IF NOT EXISTS idx_host_security_peers_last_seen ON host_security_peers (last_seen);

-- Redacted config change diffs sent by agents (000079).
CREATE TABLE IF NOT EXISTS host_security_config_diffs (
    id            TEXT PRIMARY KEY,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    source        TEXT NOT NULL CHECK (source IN ('config', 'unit')),
    sha256_before TEXT NOT NULL DEFAULT '',
    sha256_after  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('ok', 'too_large', 'binary', 'withheld', 'too_many', 'hidden_only')),
    lines         JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (octet_length(lines::text) <= 65536),
    added         INT NOT NULL DEFAULT 0,
    removed       INT NOT NULL DEFAULT 0,
    redacted      INT NOT NULL DEFAULT 0,
    truncated     BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (host_id, path, sha256_before, sha256_after)
);
CREATE INDEX IF NOT EXISTS idx_host_security_config_diffs_host_path ON host_security_config_diffs (host_id, path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_config_diffs_host_created ON host_security_config_diffs (host_id, created_at);
CREATE INDEX IF NOT EXISTS idx_host_security_config_diffs_created ON host_security_config_diffs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_events_last ON host_security_events (last_seen DESC);

-- Apple devices registered for push notifications (apple_push destinations).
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

-- Last reported mode, owner and modified time of watched config files and
-- systemd units, to tell a permission change from a content change.
CREATE TABLE IF NOT EXISTS host_security_file_attrs (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('config', 'unit')),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    mtime TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- 000084: the package that owns the file, '' when none or not yet reported.
    pkg TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (host_id, kind, path)
);

-- 000083: per-report history snapshots and the server-only peer address key.
CREATE TABLE IF NOT EXISTS host_security_report_details (
    report_id TEXT PRIMARY KEY REFERENCES host_security_reports(id) ON DELETE CASCADE,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    collected_at TIMESTAMP(3) NOT NULL,
    received_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    detail JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_host_security_report_details_host
    ON host_security_report_details (host_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_report_details_received
    ON host_security_report_details (received_at);

CREATE TABLE IF NOT EXISTS security_peer_ip_key (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    key BYTEA NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
