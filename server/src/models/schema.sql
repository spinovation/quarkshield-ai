-- QuarkShield Desktop & Host PQC Vulnerability Scanner Database Schema

CREATE TABLE IF NOT EXISTS fleet_tokens (
  id VARCHAR(100) PRIMARY KEY,
  name VARCHAR(255) UNIQUE NOT NULL,
  token VARCHAR(255) UNIQUE NOT NULL,
  status VARCHAR(50) DEFAULT 'active',
  last_sync TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS fleet_machines (
  id VARCHAR(100) PRIMARY KEY,
  token_id VARCHAR(100) REFERENCES fleet_tokens(id) ON DELETE SET NULL,
  hostname VARCHAR(255) NOT NULL,
  os VARCHAR(100) NOT NULL,
  arch VARCHAR(50),
  ip VARCHAR(100),
  agent_version VARCHAR(50) DEFAULT '2.0.0',
  status VARCHAR(50) DEFAULT 'online',
  risk_level VARCHAR(50) DEFAULT 'medium',
  quantum_risk_score INTEGER DEFAULT 0,
  asset_count INTEGER DEFAULT 0,
  vulnerable_count INTEGER DEFAULT 0,
  -- DEF-48: reconcile the agent's raw artifact count with the console's de-noised
  -- inventory. raw_asset_count = total artifacts the agent sent (pre trust-store
  -- collapse); deduped_cert_count = public-CA trust-store certs folded into trust anchors.
  raw_asset_count INTEGER,
  deduped_cert_count INTEGER,
  last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS assets (
  id VARCHAR(100) PRIMARY KEY,
  machine_id VARCHAR(100) REFERENCES fleet_machines(id) ON DELETE CASCADE,
  type VARCHAR(50) NOT NULL,
  name VARCHAR(255) NOT NULL,
  algorithm VARCHAR(100) NOT NULL,
  key_size INTEGER,
  hash_algorithm VARCHAR(50),
  is_vulnerable BOOLEAN DEFAULT true,
  risk_level VARCHAR(50) NOT NULL,
  status VARCHAR(50) NOT NULL,
  description TEXT,
  recommendation TEXT,
  explainer TEXT,
  compliance_violations TEXT[],
  path TEXT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Ensure migration on existing tables
ALTER TABLE assets ADD COLUMN IF NOT EXISTS path TEXT;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS tenant_name VARCHAR(255);
ALTER TABLE assets ADD COLUMN IF NOT EXISTS source VARCHAR(100) DEFAULT 'endpoint';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS source_ref VARCHAR(500);
ALTER TABLE assets ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP;
-- Crypto usage/dependency map P0: persist the CryptoPurpose classification (cryptoPurpose.ts)
-- at ingest so the inventory is queryable by purpose (key_establishment / tls_certificate /
-- code_or_data_signing / ca_trust_anchor / ssh_authentication / rsa_key_transport / symmetric /
-- configuration / unknown). Nullable so existing rows + legacy ingest paths are unaffected.
ALTER TABLE assets ADD COLUMN IF NOT EXISTS purpose VARCHAR(40);
CREATE INDEX IF NOT EXISTS idx_assets_purpose ON assets(purpose);
-- CMVP & FIPS compliance mapping, Stage 1: FIPS ALGORITHM status is computed on read by
-- server/src/lib/fipsAlgorithmStatus.ts (single source of truth) — deliberately NOT persisted.
-- A stored copy had no reader and would silently go stale on every FIPS_TABLE_VERSION change.
-- Add a column (with a table-version stamp) only when a SQL-side filter actually needs one.
-- CMVP & FIPS compliance mapping, Stage 3: the cryptographic MODULE that holds a key, as the
-- KMS / vault connector's API reported it (a stable key into lib/cmvpModules.ts, e.g.
-- 'gcp-kms-hsm'), plus the fact it was derived from. The CMVP certificate, its status and
-- its sunset are resolved on read from the versioned map and deliberately NOT stored: a
-- stored certificate would go stale when NIST moves it to Historical. NULL = not observed.
ALTER TABLE assets ADD COLUMN IF NOT EXISTS crypto_module VARCHAR(60);
ALTER TABLE assets ADD COLUMN IF NOT EXISTS crypto_module_evidence TEXT;
-- CMVP/FIPS Stage 4: host module identity reported by the agent (name, version, FIPS provider,
-- operating environment). Identity only: the certificate is looked up on read, never stored.
ALTER TABLE assets ADD COLUMN IF NOT EXISTS crypto_module_detail JSONB;
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS crypto_modules JSONB;
ALTER TABLE git_scans ADD COLUMN IF NOT EXISTS tenant_name VARCHAR(255);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS hardware_uuid VARCHAR(100);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS computer_name VARCHAR(255);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS last_sync TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP;

-- Parameterized fleet commands (Fleet Probe + push-upgrade shared channel).
-- `command` stays the type discriminator ('scan_and_sync', 'probe', later 'upgrade');
-- `args` carries typed parameters (e.g. probe targets). Existing rows keep working
-- with an empty args object. `issued_by` records the admin who queued the command for
-- the audit trail; `scope` labels how it was triggered (machine | group | all).
ALTER TABLE fleet_commands ADD COLUMN IF NOT EXISTS args JSONB DEFAULT '{}'::jsonb;
ALTER TABLE fleet_commands ADD COLUMN IF NOT EXISTS issued_by VARCHAR(255);
ALTER TABLE fleet_commands ADD COLUMN IF NOT EXISTS scope VARCHAR(50);

-- Per-tenant kill switch for remote endpoint probing (Fleet Probe agent opt-out).
-- When a row exists with probe_enabled = false, the server refuses to enqueue probe
-- commands for that tenant. Absent row = enabled (default on). Separate from the
-- per-host local agent flag, which the agent enforces itself.
CREATE TABLE IF NOT EXISTS tenant_probe_policy (
  tenant_name VARCHAR(255) PRIMARY KEY,
  probe_enabled BOOLEAN NOT NULL DEFAULT true,
  updated_by VARCHAR(255),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Projects (BILL-4 / OSCAL): a Project is an authorization boundary (a Program of
-- Record, a location/region, or a business unit). Every tenant can create them;
-- each Project produces its own OSCAL SSP + POA&M from a scoped set of assets.
-- scope_machine_ids / scope_sources = NULL or empty means "all of the tenant's assets".
CREATE TABLE IF NOT EXISTS projects (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  description TEXT,
  system_id VARCHAR(100),
  impact_level VARCHAR(20) DEFAULT 'moderate',
  scope_machine_ids TEXT[],
  scope_sources TEXT[],
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_projects_tenant ON projects (LOWER(tenant_name));
ALTER TABLE projects ADD COLUMN IF NOT EXISTS framework VARCHAR(40) DEFAULT 'nist-800-53r5';

-- Per-control assessment rows for a project (BILL-4b). Seeded from the crypto control
-- catalog for the project's framework; status auto-suggested from the CBOM, then edited.
-- This is the "Corrective Action Project" grid and the source for SSP/POA&M generation.
CREATE TABLE IF NOT EXISTS project_controls (
  id VARCHAR(100) PRIMARY KEY,
  project_id VARCHAR(100) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  control_key VARCHAR(20) NOT NULL,       -- stable 800-53 anchor (e.g. SC-13)
  control_id VARCHAR(40) NOT NULL,        -- framework-specific id (e.g. 3.13.11)
  title VARCHAR(255),
  kind VARCHAR(20),
  status VARCHAR(20) DEFAULT 'in_progress', -- compliant | non_compliant | in_progress | not_applicable
  auto_status VARCHAR(20),                 -- CBOM-derived suggestion
  owner VARCHAR(255),
  percent_complete INTEGER DEFAULT 0,
  target_date DATE,
  comments TEXT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (project_id, control_key)
);
CREATE INDEX IF NOT EXISTS idx_project_controls_project ON project_controls (project_id);

-- Agent download analytics: one row per agent-binary download, with OS (from the
-- filename), client IP + country (Cloudflare headers), and city/region (best-effort
-- geo lookup). Powers the SEO & GEO Analytics "Agent Downloads" view.
CREATE TABLE IF NOT EXISTS agent_downloads (
  id VARCHAR(100) PRIMARY KEY,
  ip VARCHAR(64),
  country VARCHAR(4),
  region VARCHAR(120),
  city VARCHAR(120),
  os VARCHAR(20),
  file VARCHAR(300),
  user_agent VARCHAR(400),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_agent_downloads_created ON agent_downloads (created_at DESC);

-- Fleet Daily Snapshots for Historical Posture Tracking (Without Polluting Seats)
CREATE TABLE IF NOT EXISTS fleet_daily_snapshots (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  snapshot_date DATE NOT NULL DEFAULT CURRENT_DATE,
  active_workstations INTEGER DEFAULT 0,
  total_assets INTEGER DEFAULT 0,
  vulnerable_assets INTEGER DEFAULT 0,
  shor_count INTEGER DEFAULT 0,
  grover_count INTEGER DEFAULT 0,
  config_violation_count INTEGER DEFAULT 0,
  average_risk_score INTEGER DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tenant_name, snapshot_date)
);

-- Fleet Commands for On-Demand Pull Requests from Central Console
CREATE TABLE IF NOT EXISTS fleet_commands (
  id VARCHAR(100) PRIMARY KEY,
  machine_id VARCHAR(100) REFERENCES fleet_machines(id) ON DELETE CASCADE,
  command VARCHAR(50) NOT NULL,
  status VARCHAR(50) DEFAULT 'pending',
  details TEXT,
  args JSONB DEFAULT '{}'::jsonb,       -- typed command parameters (e.g. probe targets)
  issued_by VARCHAR(255),               -- admin who queued the command (audit trail)
  scope VARCHAR(50),                    -- how it was triggered: machine | group | all
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  completed_at TIMESTAMP WITH TIME ZONE
);

-- ==========================================
-- ADMIN PANEL SCHEMAS (QUARKSHIELD REPLICA)
-- ==========================================

CREATE TABLE IF NOT EXISTS admin_users (
  id VARCHAR(100) PRIMARY KEY,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255),
  salt VARCHAR(255),
  role VARCHAR(50) DEFAULT 'user',
  email_verified BOOLEAN DEFAULT true,
  two_factor_enabled BOOLEAN DEFAULT false,
  two_factor_secret VARCHAR(255),
  cmdb_enabled BOOLEAN DEFAULT true,
  playbook_enabled BOOLEAN DEFAULT true,
  web3_enabled BOOLEAN DEFAULT true,
  row_locked BOOLEAN DEFAULT false,
  company VARCHAR(255),
  last_login TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_clients (
  id VARCHAR(100) PRIMARY KEY,
  name VARCHAR(255) UNIQUE NOT NULL,
  display_name VARCHAR(255),
  app_port INTEGER DEFAULT 5050,
  db_port INTEGER DEFAULT 5432,
  status VARCHAR(50) DEFAULT 'active',
  subscription_tier VARCHAR(50) DEFAULT 'growth',
  mca_limit INTEGER DEFAULT 250,
  two_factor_policy VARCHAR(50) DEFAULT 'mandatory',
  user_count INTEGER DEFAULT 1,
  asset_count INTEGER DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Idempotent schema migrations for existing databases
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS display_name VARCHAR(255);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS two_factor_policy VARCHAR(50) DEFAULT 'mandatory';
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS contact_name VARCHAR(255);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS admin_email VARCHAR(255);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS phone VARCHAR(50);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS address VARCHAR(255);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS city VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS state VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS country VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS postal_code VARCHAR(50);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS account_type VARCHAR(50) DEFAULT 'corporate';
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS customer_id VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS stripe_payment_link VARCHAR(500);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS stripe_payment_status VARCHAR(50) DEFAULT 'unpaid';
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP;

ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS customer_id VARCHAR(100);
ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS contact_name VARCHAR(255);
ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS contact_email VARCHAR(255);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS customer_id VARCHAR(100);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS salt VARCHAR(255);

ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255);
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS salt VARCHAR(255);
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN DEFAULT false;
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS two_factor_secret VARCHAR(255);
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN DEFAULT false;

CREATE TABLE IF NOT EXISTS tenant_users (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  email VARCHAR(255) NOT NULL,
  first_name VARCHAR(100),
  last_name VARCHAR(100),
  role VARCHAR(50) DEFAULT 'secops',
  two_factor_enabled BOOLEAN DEFAULT false,
  two_factor_secret VARCHAR(255),
  status VARCHAR(50) DEFAULT 'active',
  must_change_password BOOLEAN DEFAULT false,
  last_login TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tenant_name, email)
);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN DEFAULT false;

CREATE TABLE IF NOT EXISTS tenant_settings (
  tenant_name VARCHAR(255) NOT NULL,
  key VARCHAR(100) NOT NULL,
  value TEXT NOT NULL,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_name, key)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id VARCHAR(100) PRIMARY KEY,
  action VARCHAR(100) NOT NULL,
  actor VARCHAR(255) NOT NULL,
  details TEXT,
  ip_address VARCHAR(100),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Time-boxed "support access" grants. GDPR: a super-admin cannot view a customer
-- tenant's component-level SBOM by default (only numeric aggregates). The tenant's
-- admin opens a time-boxed, auto-expiring, audit-logged window to unlock drill-down.
-- A grant is ACTIVE when revoked_at IS NULL AND expires_at > now().
CREATE TABLE IF NOT EXISTS support_access_grants (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  granted_by VARCHAR(255) NOT NULL,
  reason TEXT,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  revoked_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_support_grants_tenant ON support_access_grants (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_support_grants_active ON support_access_grants (expires_at) WHERE revoked_at IS NULL;

-- Read-only machine-to-machine posture tokens (QSG platform-integration spec).
-- A tenant admin mints a token (shown once); only its SHA-256 hash is stored. The
-- token is BOUND to one tenant and carries explicit scopes (today: posture:read).
-- Used as `Authorization: Bearer qsg_svc_<secret>` on the posture endpoints only.
CREATE TABLE IF NOT EXISTS service_tokens (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  token_hash CHAR(64) NOT NULL UNIQUE,          -- SHA-256 hex of the plaintext token
  scopes TEXT[] NOT NULL DEFAULT '{posture:read}',
  created_by VARCHAR(255),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  expires_at TIMESTAMP WITH TIME ZONE,
  last_used_at TIMESTAMP WITH TIME ZONE,
  revoked BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS idx_service_tokens_hash ON service_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_service_tokens_tenant ON service_tokens(LOWER(tenant_name));

CREATE TABLE IF NOT EXISTS admin_licenses (
  id VARCHAR(100) PRIMARY KEY,
  license_key VARCHAR(255) UNIQUE NOT NULL,
  tenant_name VARCHAR(255) NOT NULL,
  tier VARCHAR(50) NOT NULL,
  duration_days INTEGER NOT NULL,
  seats INTEGER DEFAULT 100,
  status VARCHAR(50) DEFAULT 'active',
  created_by VARCHAR(255) DEFAULT 'admin',
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Seed the single platform super admin. No password is committed; it is set via
-- the break-glass bootstrap (BOOTSTRAP_ADMIN_* env) or the reset email.
INSERT INTO admin_users
  (id, email, password_hash, salt, role, email_verified, cmdb_enabled, playbook_enabled,
   web3_enabled, row_locked, company, must_change_password, last_login)
VALUES
  ('usr-super', 'superadmin@quarkshield.ai', NULL, NULL, 'superadmin', true, true, true, true, false,
   'QuarkShield Core', true, CURRENT_TIMESTAMP)
ON CONFLICT (email) DO NOTHING;  -- create-only; never overwrite a real password on restart

-- (Removed) Seed rows for specific client organizations and their tenant admins. They
-- were re-inserted on every boot, so a named tenant could never be deleted and got an
-- account no other tenant gets. Tenants and their admins are created only through
-- onboarding (Super Admin console / self-registration), the same way for everyone.

-- SECURITY: the license keys that used to be seeded here were committed to a public
-- repository and are accepted as fleet enrollment credentials by /api/scan/agent/ingest.
-- They are revoked on every boot so no install keeps honouring them. Real licenses are
-- generated from the Super Admin console (POST /api/admin/licenses/generate).
UPDATE admin_licenses SET status = 'revoked'
WHERE license_key IN (
  'QS-CORP-SPINOVATIONCORP-6C894B76-DA9EF3D8',
  'QS-CORP-APEXDEFENSELABS-6AC90C8C-A34F928E',
  'QS-CORP-DEMOCLIENT-6C8A00AF-E49AB1C1',
  'QS-CORP-DEMOCLIENT-6AF00609-C7486296',
  'QS-PARTNER-APEXCYBERDEFENSEMSP-6ACF8523-56AAF752',
  'QS-PARTNER-APEXCYBERDEFENSEMSP-6ACF8540-E2611017',
  'QS-PARTNER-APEXCYBERDEFENSEMSP-6ACF87F9-B61B99FC',
  'QS-PARTNER-APEXCYBERDEFENSEMSP-6AF7E81F-457D9F5B',
  'QS-PARTNER-APEXCYBERDEFENSEMSP-6B05175B-D5CF3CE4',
  'QS-PARTNER-APEXCYBERDEFENSEMSP-6B124697-74B82994',
  'QS-PARTNER-PARTNERTEST-6AF00609-C7486296',
  'QS-PARTNER-AMBEROON-6B273FAD-218F40C9'
) AND status <> 'revoked';

-- Remote Git Repository Security & PQC Audit Logs
CREATE TABLE IF NOT EXISTS git_scans (
  id VARCHAR(100) PRIMARY KEY,
  provider VARCHAR(50) NOT NULL,
  repo_url VARCHAR(500) NOT NULL,
  repo_name VARCHAR(255) NOT NULL,
  branch VARCHAR(100) DEFAULT 'main',
  commit_hash VARCHAR(100),
  quantum_risk_score INTEGER DEFAULT 0,
  total_assets INTEGER DEFAULT 0,
  vulnerable_count INTEGER DEFAULT 0,
  pqc_count INTEGER DEFAULT 0,
  critical_count INTEGER DEFAULT 0,
  high_count INTEGER DEFAULT 0,
  medium_count INTEGER DEFAULT 0,
  summary_text TEXT,
  findings JSONB,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- IDEMPOTENT WORKSTATION DEDUPLICATION MIGRATION
-- Purge duplicate enrollment rows and keep strictly the latest sync per machine
-- =========================================================================

-- (Removed) Developer-specific machine dedup/rename migrations that ran on
-- every boot: they deleted machines by hostname and renamed EVERY darwin
-- machine to one name with a fixed hardware_uuid, corrupting multi-Mac
-- tenants (DEF-18/35). One-time cleanups do not belong in the boot schema.

-- 4. Ensure computer_name is populated for other known physical machines
UPDATE fleet_machines 
SET computer_name = hostname 
WHERE computer_name IS NULL OR computer_name = '';

-- (Owner-specific boot-time snapshot/asset-count statements removed; snapshots are
--  written by ingest for every tenant.)

-- Backfill existing assets with tenant_name, source, and source_ref from fleet_machines
UPDATE assets 
SET 
  tenant_name = COALESCE(assets.tenant_name, m.tenant_name),
  source = COALESCE(assets.source, 'endpoint_deploy'),
  source_ref = COALESCE(assets.source_ref, m.hostname, 'workstation')
FROM fleet_machines m
WHERE assets.machine_id = m.id AND (assets.tenant_name IS NULL OR assets.source IS NULL);

-- =========================================================================
-- 7. CI/CD PIPELINE CBOM SECURITY GATES
-- =========================================================================

CREATE TABLE IF NOT EXISTS ci_security_gates (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  provider VARCHAR(50) NOT NULL, -- 'github', 'gitlab', 'bitbucket', 'cli'
  repo_name VARCHAR(255) NOT NULL,
  repo_url VARCHAR(500),
  branch VARCHAR(100) DEFAULT 'main',
  pr_number VARCHAR(50),
  commit_hash VARCHAR(100),
  commit_author VARCHAR(255),
  commit_message TEXT,
  status VARCHAR(50) NOT NULL DEFAULT 'PASSED', -- 'PASSED', 'BLOCKED', 'WARNING'
  violations_count INTEGER DEFAULT 0,
  critical_count INTEGER DEFAULT 0,
  high_count INTEGER DEFAULT 0,
  medium_count INTEGER DEFAULT 0,
  quantum_risk_score INTEGER DEFAULT 0,
  policy_name VARCHAR(100) DEFAULT 'CNSA 2.0 Strict Gate',
  findings JSONB DEFAULT '[]'::jsonb,
  markdown_report TEXT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ci_gate_policies (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  block_on_rsa BOOLEAN DEFAULT true,
  block_on_ecc BOOLEAN DEFAULT true,
  block_on_deprecated_hash BOOLEAN DEFAULT true, -- MD5, SHA1
  block_on_hardcoded_keys BOOLEAN DEFAULT true,
  max_quantum_risk_score INTEGER DEFAULT 45,
  enforce_cnsa_2026 BOOLEAN DEFAULT true,
  is_default BOOLEAN DEFAULT true,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(tenant_name, name)
);

-- =========================================================================
-- 8. ENTERPRISE PKI & CLOUD VAULT CONNECTORS
-- =========================================================================

CREATE TABLE IF NOT EXISTS pki_connectors (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  provider VARCHAR(50) NOT NULL, -- 'aws_kms', 'azure_keyvault', 'hashicorp_vault', 'gcp_kms', 'ad_cs'
  endpoint_url VARCHAR(500),
  auth_type VARCHAR(50) DEFAULT 'token', -- 'iam_role', 'service_principal', 'token', 'kerberos'
  config_summary JSONB DEFAULT '{}'::jsonb,
  sync_status VARCHAR(50) DEFAULT 'active', -- 'active', 'syncing', 'error', 'idle'
  total_keys_discovered INTEGER DEFAULT 0,
  vulnerable_keys_count INTEGER DEFAULT 0,
  pqc_ready_count INTEGER DEFAULT 0,
  last_sync_at TIMESTAMP WITH TIME ZONE,
  last_error TEXT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS pki_synced_assets (
  id VARCHAR(100) PRIMARY KEY,
  connector_id VARCHAR(100) REFERENCES pki_connectors(id) ON DELETE CASCADE,
  tenant_name VARCHAR(255) NOT NULL,
  asset_name VARCHAR(255) NOT NULL,
  asset_type VARCHAR(50) NOT NULL, -- 'asymmetric_key', 'symmetric_key', 'certificate', 'ca_root', 'template'
  algorithm VARCHAR(100) NOT NULL,
  key_size INTEGER,
  curve VARCHAR(50),
  is_vulnerable BOOLEAN DEFAULT true,
  risk_level VARCHAR(50) NOT NULL DEFAULT 'critical',
  quantum_threat VARCHAR(255),
  status VARCHAR(100) DEFAULT 'Active',
  rotation_enabled BOOLEAN DEFAULT false,
  expires_at TIMESTAMP WITH TIME ZONE,
  raw_metadata JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- -------------------------------------------------------------------------
-- 8b. FLEET CA HIERARCHY (axis #2, Phase 1)
-- One row per distinct certificate (de-duped by fingerprint256, the same
-- trust-store-collapse the fleet already uses for public CA certs), plus the
-- places each was sighted. Each cert arrives ALREADY A1-graded (a1_status is
-- the stored fipsAlgorithmStatus().status for its signature); the hierarchy
-- builder (lib/pkiFleetHierarchy.ts) links + rolls up but never grades.
-- See docs/PKI_HIERARCHY_AND_CA_READINESS_DESIGN.md §4.
-- -------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS pki_certificates (
  id                TEXT PRIMARY KEY,            -- deterministic: 'cert:' || fingerprint256
  tenant_name       VARCHAR(255) NOT NULL,       -- canonical lowercase (see tenant-casing fix)
  fingerprint256    TEXT NOT NULL,
  subject_dn        TEXT NOT NULL,
  issuer_dn         TEXT NOT NULL,
  subject_key_id    TEXT,                         -- SKI (hex), parent side of AKI->SKI link
  authority_key_id  TEXT,                         -- AKI (hex), child side
  serial_number     TEXT,
  is_ca             BOOLEAN NOT NULL DEFAULT false, -- basicConstraints cA
  path_len          INTEGER,                      -- basicConstraints pathLenConstraint
  is_self_signed    BOOLEAN NOT NULL DEFAULT false,
  signature_oid     TEXT,                         -- raw signatureAlgorithm OID
  signature_label   TEXT,                         -- labelForOid()
  signing_key_bits  INTEGER,                      -- issuer key size (A1 input)
  not_before        TIMESTAMP WITH TIME ZONE,
  not_after         TIMESTAMP WITH TIME ZONE,
  a1_status         TEXT,                         -- fipsAlgorithmStatus().status for the signature
  pq_signature      BOOLEAN NOT NULL DEFAULT false,
  der               BYTEA,                        -- optional, when captured
  first_seen        TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen         TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (tenant_name, fingerprint256)
);
CREATE INDEX IF NOT EXISTS idx_pki_certificates_tenant ON pki_certificates (LOWER(tenant_name));

CREATE TABLE IF NOT EXISTS pki_cert_sightings (
  cert_id         TEXT NOT NULL REFERENCES pki_certificates(id) ON DELETE CASCADE,
  source          TEXT NOT NULL,                  -- 'agent'|'agent_service'|'agent_probe'|'probe'
  source_ref      TEXT NOT NULL DEFAULT '',       -- machine_id / connector_id / probe target / repo
  role_at_source  TEXT,                            -- 'root'|'intermediate'|'leaf'|'trust_anchor'
  host            TEXT,                            -- distinct machine the cert serves, when known
  service         TEXT,                            -- distinct serving endpoint, when known
  seen_at         TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (cert_id, source, source_ref)
);

-- Certificate inventory (lib/certInventory.ts): details read from the certificate, and
-- exactly where each one was found.
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS san_dns              TEXT[];
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS san_ip               TEXT[];
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS san_count            INTEGER;
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS ext_key_usage        TEXT[];
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS public_key_algorithm TEXT;
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS public_key_bits      INTEGER;
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS spki_sha256          TEXT;
ALTER TABLE pki_certificates ADD COLUMN IF NOT EXISTS is_public_tls        BOOLEAN; -- CA/Browser Forum policy present
ALTER TABLE pki_cert_sightings ADD COLUMN IF NOT EXISTS machine_id VARCHAR(100) REFERENCES fleet_machines(id) ON DELETE CASCADE;
ALTER TABLE pki_cert_sightings ADD COLUMN IF NOT EXISTS path       TEXT;
ALTER TABLE pki_cert_sightings ADD COLUMN IF NOT EXISTS confidence TEXT;  -- 'high'|'medium'|'low'
ALTER TABLE pki_cert_sightings ADD COLUMN IF NOT EXISTS managed_by TEXT;  -- 'certbot'|'acme.sh'
ALTER TABLE pki_cert_sightings ADD COLUMN IF NOT EXISTS detail     JSONB; -- web server binding
CREATE INDEX IF NOT EXISTS idx_pki_sightings_machine ON pki_cert_sightings (machine_id);
-- When the host last sent a full certificate inventory; NULL = its agent does not.
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS cert_inventory_at TIMESTAMP WITH TIME ZONE;

-- Certificate expiry alerts (lib/certExpiryAlertRunner.ts): what each tenant has already
-- been told, per stage and channel. No foreign key to pki_certificates on purpose: a host
-- rescan can drop and re-add a certificate row, and that must not repeat its alerts.
CREATE TABLE IF NOT EXISTS cert_expiry_alert_log (
  tenant_name VARCHAR(255) NOT NULL,              -- canonical lowercase
  cert_id     TEXT NOT NULL,
  stage       TEXT NOT NULL,                      -- 'warning'|'critical'|'expired'
  channel     TEXT NOT NULL,                      -- 'email'|'webhook'
  not_after   TIMESTAMP WITH TIME ZONE,
  sent_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_name, cert_id, stage, channel)
);

-- Certificate lifecycle management (CLM), Phase 0b: authority foundations.
--
-- clm_approver_keys: public keys a tenant's approver uses to sign grants and device
-- enrollments. The private key never reaches QuarkShield. The server checks signatures
-- to refuse bad uploads early; helpers and runners pin the key themselves and do not
-- rely on this table.
CREATE TABLE IF NOT EXISTS clm_approver_keys (
  tenant_name   VARCHAR(255) NOT NULL,            -- canonical lowercase
  key_id        TEXT NOT NULL,                    -- hex SHA-256 of the raw public key
  public_key    TEXT NOT NULL,                    -- base64 Ed25519
  label         TEXT NOT NULL,
  status        VARCHAR(20) NOT NULL DEFAULT 'active',   -- active | revoked
  statement     TEXT NOT NULL,                    -- the self-signed statement, as uploaded
  registered_by TEXT NOT NULL,
  created_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at    TIMESTAMP WITH TIME ZONE,
  revoked_by    TEXT,
  PRIMARY KEY (tenant_name, key_id)
);

-- clm_job_events: the CLM audit log, one hash chain per tenant (lib/clmEvents.ts).
-- Rows are only ever inserted.
CREATE TABLE IF NOT EXISTS clm_job_events (
  tenant_name VARCHAR(255) NOT NULL,              -- canonical lowercase
  seq         BIGINT NOT NULL,
  job_id      TEXT,
  event_type  VARCHAR(50) NOT NULL,
  actor       TEXT NOT NULL,
  body        TEXT NOT NULL,                      -- canonical JSON
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL,
  created_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_name, seq)
);

-- clm_devices: helpers (on web servers) and runners (the host that talks to CAs). Each
-- has its own Ed25519 key and signs every request with it. A device exists only with an
-- enrollment signed by the tenant's approver.
CREATE TABLE IF NOT EXISTS clm_devices (
  id              TEXT PRIMARY KEY,
  tenant_name     VARCHAR(255) NOT NULL,          -- canonical lowercase
  machine_id      VARCHAR(100) REFERENCES fleet_machines(id) ON DELETE SET NULL,
  role            VARCHAR(20) NOT NULL,           -- helper | runner
  host            TEXT NOT NULL,
  public_key      TEXT NOT NULL,                  -- base64 Ed25519
  key_sha256      TEXT NOT NULL UNIQUE,           -- a device key belongs to one device, in one tenant
  key_protection  VARCHAR(20) NOT NULL,           -- software | tpm | pkcs11
  enrollment      TEXT NOT NULL,                  -- the approver-signed enrollment, as presented
  approver_key_id TEXT NOT NULL,
  status          VARCHAR(20) NOT NULL DEFAULT 'active',   -- active | revoked
  created_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  revoked_at      TIMESTAMP WITH TIME ZONE,
  revoked_by      TEXT,
  last_seen_at    TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_clm_devices_tenant ON clm_devices (tenant_name);

-- One-time codes a tenant admin creates so a device may present its enrollment. Only
-- the SHA-256 of a code is stored.
CREATE TABLE IF NOT EXISTS clm_enroll_codes (
  code_hash   TEXT PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  role        VARCHAR(20) NOT NULL,
  host        TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at  TIMESTAMP WITH TIME ZONE NOT NULL,
  used_at     TIMESTAMP WITH TIME ZONE,
  device_id   TEXT
);

-- Nonces seen in signed device requests, kept for longer than a request stays valid.
CREATE TABLE IF NOT EXISTS clm_device_nonces (
  device_id TEXT NOT NULL,
  nonce     TEXT NOT NULL,
  seen_at   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (device_id, nonce)
);

-- clm_bindings: one certificate on one service, on one helper.
CREATE TABLE IF NOT EXISTS clm_bindings (
  id              TEXT PRIMARY KEY,
  tenant_name     VARCHAR(255) NOT NULL,
  device_id       TEXT NOT NULL REFERENCES clm_devices(id),
  label           TEXT NOT NULL,
  current_cert_id TEXT REFERENCES pki_certificates(id) ON DELETE SET NULL,
  managed_by      VARCHAR(20) NOT NULL DEFAULT 'clm',      -- clm | tlm | external
  rollout_group   TEXT,
  paused          BOOLEAN NOT NULL DEFAULT false,
  created_by      TEXT NOT NULL,
  created_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_clm_bindings_tenant ON clm_bindings (tenant_name);
-- The certificate the helper says is installed for the binding. The scheduler works out
-- from its dates when a renewal is due.
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS installed_fingerprint TEXT;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS installed_serial      TEXT;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS installed_not_before  TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS installed_not_after   TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS installed_reported_at TIMESTAMP WITH TIME ZONE;
-- The installed certificate itself (public), so a runner can ask the certificate authority
-- when to renew it (ARI, RFC 9773), and what the authority answered. The answer counts
-- only while ari_fingerprint is the installed certificate.
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS installed_cert_pem    TEXT;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS ari_fingerprint       TEXT;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS ari_window_start      TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS ari_window_end        TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS ari_explanation_url   TEXT;
ALTER TABLE clm_bindings ADD COLUMN IF NOT EXISTS ari_checked_at        TIMESTAMP WITH TIME ZONE;

-- clm_grants: approver-signed statements of what CLM may do for a binding. `body` is
-- the exact signed bytes. Rows are never edited; a newer version supersedes an older one.
CREATE TABLE IF NOT EXISTS clm_grants (
  binding_id      TEXT NOT NULL REFERENCES clm_bindings(id),
  version         INTEGER NOT NULL,
  grant_id        TEXT NOT NULL,
  tenant_name     VARCHAR(255) NOT NULL,
  kind            VARCHAR(30) NOT NULL DEFAULT 'certificate',
  body            TEXT NOT NULL,
  body_sha256     TEXT NOT NULL,
  signature       TEXT NOT NULL,
  approver_key_id TEXT NOT NULL,
  runner_keys     TEXT[] NOT NULL DEFAULT '{}',
  expires_at      TIMESTAMP WITH TIME ZONE NOT NULL,
  revoked_at      TIMESTAMP WITH TIME ZONE,
  created_by      TEXT NOT NULL,
  created_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (binding_id, version)
);
CREATE INDEX IF NOT EXISTS idx_clm_grants_tenant ON clm_grants (tenant_name);

-- clm_jobs: one renewal of one binding, under one grant version. A job is a pointer to
-- a grant: it holds no names, paths or commands. csr_pem and certificate_pem are public
-- material passed between the helper and the runner; a private key is never stored here.
CREATE TABLE IF NOT EXISTS clm_jobs (
  id               TEXT PRIMARY KEY,
  tenant_name      VARCHAR(255) NOT NULL,
  binding_id       TEXT NOT NULL REFERENCES clm_bindings(id),
  grant_id         TEXT NOT NULL,
  grant_version    INTEGER NOT NULL,
  kind             VARCHAR(30) NOT NULL DEFAULT 'certificate',
  trigger          VARCHAR(20) NOT NULL,                    -- expiry | ari | policy | manual | emergency
  state            VARCHAR(30) NOT NULL DEFAULT 'SCHEDULED',
  resume_state     VARCHAR(30),                             -- where a RETRY_WAIT job continues
  active           BOOLEAN NOT NULL DEFAULT true,           -- false once the job no longer blocks the binding
  attempts         INTEGER NOT NULL DEFAULT 0,              -- leases of the current step
  lease_device_id  TEXT,
  lease_expires_at TIMESTAMP WITH TIME ZONE,
  not_before       TIMESTAMP WITH TIME ZONE,
  csr_pem          TEXT,
  certificate_pem  TEXT,
  cert_fingerprint TEXT,
  cert_serial      TEXT,
  cert_not_after   TIMESTAMP WITH TIME ZONE,
  error_code       TEXT,
  error_message    TEXT,
  created_by       TEXT NOT NULL,
  created_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  closed_at        TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_clm_jobs_tenant ON clm_jobs (tenant_name, created_at);
-- A binding has at most one job in progress.
CREATE UNIQUE INDEX IF NOT EXISTS idx_clm_jobs_one_active ON clm_jobs (binding_id) WHERE active;

-- clm_emergency_orders: the approver's signed orders to replace the certificates of
-- some bindings at once. The console stores an order and starts one job per binding; it
-- cannot write one. Every device checks the order against the approver key it pinned.
CREATE TABLE IF NOT EXISTS clm_emergency_orders (
  id               TEXT PRIMARY KEY,                        -- the order_id the approver signed
  tenant_name      VARCHAR(255) NOT NULL,
  body             TEXT NOT NULL,
  body_sha256      TEXT NOT NULL,
  signature        TEXT NOT NULL,
  approver_key_id  TEXT NOT NULL,
  reason           VARCHAR(40) NOT NULL,                    -- key_compromise | ca_incident
  use_backup_ca    BOOLEAN NOT NULL DEFAULT false,
  binding_count    INTEGER NOT NULL,
  expires_at       TIMESTAMP WITH TIME ZONE NOT NULL,
  created_by       TEXT NOT NULL,
  created_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_clm_emergency_orders_tenant ON clm_emergency_orders (tenant_name, created_at);
-- Set on a job that an emergency order started. Such a job skips the maintenance windows.
ALTER TABLE clm_jobs ADD COLUMN IF NOT EXISTS emergency_order_id TEXT;
CREATE INDEX IF NOT EXISTS idx_clm_jobs_emergency ON clm_jobs (emergency_order_id) WHERE emergency_order_id IS NOT NULL;

-- clm_revocations: the approver's signed orders to revoke one certificate each. The
-- console stores and passes an order on; it cannot write one. A runner named in the
-- binding's grant checks the order against the approver key it pinned, then asks the
-- certificate authority. REQUESTED means the authority accepted the request.
CREATE TABLE IF NOT EXISTS clm_revocations (
  id               TEXT PRIMARY KEY,                        -- the order_id the approver signed
  tenant_name      VARCHAR(255) NOT NULL,
  binding_id       TEXT NOT NULL REFERENCES clm_bindings(id),
  body             TEXT NOT NULL,
  body_sha256      TEXT NOT NULL,
  signature        TEXT NOT NULL,
  approver_key_id  TEXT NOT NULL,
  cert_fingerprint TEXT NOT NULL,
  cert_serial      TEXT NOT NULL,
  certificate_pem  TEXT NOT NULL,
  reason           VARCHAR(40) NOT NULL,
  revoke_in_use    BOOLEAN NOT NULL DEFAULT false,
  state            VARCHAR(20) NOT NULL DEFAULT 'QUEUED',   -- QUEUED | REQUESTED | FAILED | CANCELLED
  already_revoked  BOOLEAN,                                 -- the authority said it was revoked before the request
  attempts         INTEGER NOT NULL DEFAULT 0,
  lease_device_id  TEXT,
  lease_expires_at TIMESTAMP WITH TIME ZONE,
  not_before       TIMESTAMP WITH TIME ZONE,
  error_code       TEXT,
  error_message    TEXT,
  expires_at       TIMESTAMP WITH TIME ZONE NOT NULL,
  created_by       TEXT NOT NULL,
  created_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  closed_at        TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_clm_revocations_tenant ON clm_revocations (tenant_name, created_at);
-- A certificate has at most one order waiting.
CREATE UNIQUE INDEX IF NOT EXISTS idx_clm_revocations_one_open ON clm_revocations (tenant_name, cert_fingerprint) WHERE state = 'QUEUED';
-- Confirmation. REQUESTED says the authority accepted the request. Whether the authority
-- then publishes the revocation is a separate fact: a runner looks for the certificate
-- in the revocation list the certificate names, and reports what it found.
-- confirm_state: NULL (not requested) | PENDING | CONFIRMED | NOT_PUBLISHED | UNCONFIRMED | EXPIRED
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_state            VARCHAR(20);
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_checks           INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_next_at          TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_lease_device_id  TEXT;
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_lease_expires_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_checked_at       TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_closed_at        TIMESTAMP WITH TIME ZONE;
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_revoked_at       TIMESTAMP WITH TIME ZONE;  -- the date in the published list
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_source           TEXT;                      -- the list that answered
ALTER TABLE clm_revocations ADD COLUMN IF NOT EXISTS confirm_message          TEXT;
CREATE INDEX IF NOT EXISTS idx_clm_revocations_confirm ON clm_revocations (tenant_name, confirm_next_at) WHERE confirm_state = 'PENDING';

-- =========================================================================
-- 9. HYBRID QUANTUM TLS REVERSE PROXIES
-- =========================================================================

CREATE TABLE IF NOT EXISTS pqc_proxies (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  name VARCHAR(255) NOT NULL,
  listen_port INTEGER NOT NULL,
  upstream_url VARCHAR(500) NOT NULL,
  tls_curve VARCHAR(100) DEFAULT 'X25519MLKEM768',
  status VARCHAR(50) DEFAULT 'planned', -- 'planned', 'deployed' (as reported by the customer)
  handshake_count INTEGER DEFAULT 0,
  active_connections INTEGER DEFAULT 0,
  cert_expiry TIMESTAMP WITH TIME ZONE,
  last_active_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- SEED INITIAL MOCK DATA FOR DEMONSTRATION & ENTERPRISE TESTING
-- =========================================================================

-- Fabricated demo rows (CI gates, PKI connectors/assets, proxies) that used to be
-- seeded into real customer tenants on every boot are removed; purge any copies.
DELETE FROM ci_security_gates WHERE id IN ('gate-pr-104', 'gate-pr-105', 'gate-pr-42', 'gate-pr-88');
DELETE FROM pki_synced_assets WHERE id IN ('pki-ast-01', 'pki-ast-02', 'pki-ast-03', 'pki-ast-04', 'pki-ast-05', 'pki-ast-06');
DELETE FROM pki_connectors WHERE id IN ('conn-aws-kms', 'conn-azure-kv', 'conn-hashi-vault', 'conn-ad-cs', 'conn-amb-aws');
DELETE FROM pqc_proxies WHERE id IN ('prx-api-ingress', 'prx-legacy-crm', 'prx-amb-gateway');

-- Seed default CI Gate policies
INSERT INTO ci_gate_policies (id, tenant_name, name, block_on_rsa, block_on_ecc, block_on_deprecated_hash, block_on_hardcoded_keys, max_quantum_risk_score, enforce_cnsa_2026, is_default)
VALUES 
  ('policy-cnsa-strict', 'global', 'CNSA 2.0 Strict Security Gate', true, true, true, true, 30, true, true),
  ('policy-standard-migration', 'global', 'NIST PQC Transition Balanced Gate', true, false, true, true, 60, false, false),
  ('policy-fips-zero-tolerance', 'global', 'Zero-Tolerance Quantum Resistant Gate', true, true, true, true, 10, true, false)
ON CONFLICT (tenant_name, name) DO NOTHING;

-- =========================================================================
-- SOFTWARE BILL OF MATERIALS (SBOM) & VULNERABILITY CATALOG SCHEMA
-- =========================================================================

CREATE TABLE IF NOT EXISTS sbom_components (
  id VARCHAR(100) PRIMARY KEY,
  tenant_name VARCHAR(255) NOT NULL,
  source VARCHAR(100) DEFAULT 'git_repo', -- 'git_repo', 'endpoint', 'ci_cd', 'container'
  source_ref VARCHAR(500),                -- repo URL or hostname
  file_path VARCHAR(500),                 -- package.json, requirements.txt, go.mod, etc.
  name VARCHAR(255) NOT NULL,
  version VARCHAR(100) NOT NULL,
  ecosystem VARCHAR(50) NOT NULL,         -- 'npm', 'pypi', 'golang', 'maven', 'os_pkg'
  purl VARCHAR(500),
  license VARCHAR(100),
  has_vulnerabilities BOOLEAN DEFAULT false,
  vuln_count INTEGER DEFAULT 0,
  max_severity VARCHAR(50) DEFAULT 'none', -- 'critical', 'high', 'medium', 'low', 'none'
  vulnerabilities JSONB DEFAULT '[]'::jsonb, -- array of { cveId, title, cvssScore, severity, fixedVersion, remediationCmd, description }
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_sbom_tenant_name ON sbom_components(tenant_name);
CREATE INDEX IF NOT EXISTS idx_sbom_source ON sbom_components(source);
CREATE INDEX IF NOT EXISTS idx_sbom_max_severity ON sbom_components(max_severity);
CREATE INDEX IF NOT EXISTS idx_sbom_ecosystem ON sbom_components(ecosystem);

-- Seed initial SBOM components for QuarkShield Platform Stack (Super Admin Only)
INSERT INTO sbom_components (id, tenant_name, source, source_ref, file_path, name, version, ecosystem, purl, license, has_vulnerabilities, vuln_count, max_severity, vulnerabilities)
VALUES
  -- QuarkShield.ai Platform Stack SBOM Components
  ('qs-plat-01', 'quarkshield.ai', 'platform_backend', 'https://github.com/spinovation/quarkshield-ai/server', 'server/package.json', 'express', '4.19.2', 'npm', 'pkg:npm/express@4.19.2', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install express@latest", "description": "High performance Express HTTP web application framework."}]'::jsonb),
  ('qs-plat-02', 'quarkshield.ai', 'platform_backend', 'https://github.com/spinovation/quarkshield-ai/server', 'server/package.json', 'pg', '8.11.5', 'npm', 'pkg:npm/pg@8.11.5', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install pg@latest", "description": "Non-blocking PostgreSQL client pool for Node.js."}]'::jsonb),
  ('qs-plat-03', 'quarkshield.ai', 'platform_backend', 'https://github.com/spinovation/quarkshield-ai/server', 'server/package.json', 'cors', '2.8.5', 'npm', 'pkg:npm/cors@2.8.5', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install cors@latest", "description": "Cross-origin resource sharing middleware with preflight handling."}]'::jsonb),
  ('qs-plat-04', 'quarkshield.ai', 'platform_backend', 'https://github.com/spinovation/quarkshield-ai/server', 'server/package.json', 'dotenv', '16.4.5', 'npm', 'pkg:npm/dotenv@16.4.5', 'BSD-2-Clause', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install dotenv@latest", "description": "Zero-dependency module that loads environment variables from .env."}]'::jsonb),
  ('qs-plat-05', 'quarkshield.ai', 'platform_backend', 'https://github.com/spinovation/quarkshield-ai/server', 'server/package.json', 'typescript', '5.4.5', 'npm', 'pkg:npm/typescript@5.4.5', 'Apache-2.0', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install -D typescript@latest", "description": "Static type checker and compiler for scalable JavaScript applications."}]'::jsonb),
  ('qs-plat-06', 'quarkshield.ai', 'platform_backend', 'https://github.com/spinovation/quarkshield-ai/server', 'server/package-lock.json', 'qs', '6.15.4', 'npm', 'pkg:npm/qs@6.15.4', 'BSD-3-Clause', false, 0, 'none', '[{"cveId": "GHSA-x5fp-wj9c-mxmx", "title": "Array-limit bypass via bracket-key comma parsing [REMEDIATED]", "cvssScore": 7.5, "severity": "high", "fixedVersion": "^6.15.4", "remediationCmd": "npm audit fix", "description": "Previously affected v6.15.3. Successfully remediated and patched to v6.15.4 via npm audit fix. Current production version verified clean."}]'::jsonb),
  ('qs-plat-07', 'quarkshield.ai', 'platform_ui', 'https://github.com/spinovation/quarkshield-ai/ui', 'ui/package.json', 'react', '19.2.6', 'npm', 'pkg:npm/react@19.2.6', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install react@latest react-dom@latest", "description": "React core UI library for high-speed cyber threat visualization."}]'::jsonb),
  ('qs-plat-08', 'quarkshield.ai', 'platform_ui', 'https://github.com/spinovation/quarkshield-ai/ui', 'ui/package.json', 'react-dom', '19.2.6', 'npm', 'pkg:npm/react-dom@19.2.6', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install react-dom@latest", "description": "React package for working with the DOM."}]'::jsonb),
  ('qs-plat-09', 'quarkshield.ai', 'platform_ui', 'https://github.com/spinovation/quarkshield-ai/ui', 'ui/package.json', 'lucide-react', '1.17.0', 'npm', 'pkg:npm/lucide-react@1.17.0', 'ISC', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install lucide-react@latest", "description": "High performance clean SVG iconography suite."}]'::jsonb),
  ('qs-plat-10', 'quarkshield.ai', 'platform_ui', 'https://github.com/spinovation/quarkshield-ai/ui', 'ui/package.json', 'vite', '8.0.12', 'npm', 'pkg:npm/vite@8.0.12', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "Latest Stable", "remediationCmd": "npm install -D vite@latest", "description": "Next-generation frontend tooling and production builder."}]'::jsonb),
  ('qs-plat-11', 'quarkshield.ai', 'platform_agent', 'https://github.com/spinovation/quarkshield-ai/agent', 'agent/auditor.go', 'pqc-scanner-engine', '2.0.0', 'golang', 'pkg:golang/quarkshield.ai/scanner-engine@2.0.0', 'Proprietary', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Zero External Dependencies (Pure Go Standard Library)", "cvssScore": 0.0, "severity": "low", "fixedVersion": "v2.0.0 Stable", "remediationCmd": "cd agent && go build -ldflags=\"-s -w\" -o binaries/pqc-scanner auditor.go", "description": "Zero external dependencies. Compiled pure Go binary utilizing crypto/x509 and standard libraries for memory-safe execution."}]'::jsonb),
  ('qs-plat-12', 'quarkshield.ai', 'container_base', 'docker.io/library/node:22-alpine', 'Dockerfile', 'node', '22-alpine', 'os_pkg', 'pkg:docker/node@22-alpine', 'MIT', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "node:22-alpine", "remediationCmd": "docker pull node:22-alpine", "description": "Hardened minimal Alpine Linux Node.js 22 LTS container base."}]'::jsonb),
  ('qs-plat-13', 'quarkshield.ai', 'container_base', 'docker.io/library/postgres:15-alpine', 'docker-compose.yml', 'postgres', '15-alpine', 'os_pkg', 'pkg:docker/postgres@15-alpine', 'PostgreSQL', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "postgres:15-alpine", "remediationCmd": "docker pull postgres:15-alpine", "description": "Lightweight, secure PostgreSQL 15 ACID enterprise database container."}]'::jsonb),
  ('qs-plat-14', 'quarkshield.ai', 'os_runtime', 'Alpine Linux 3.22 (x86_64)', '/usr/bin/openssl', 'openssl', '3.5.8-r0', 'os_pkg', 'pkg:alpine/openssl@3.5.8-r0', 'Apache-2.0', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities (Patched OpenSSL 3.5)", "cvssScore": 0.0, "severity": "low", "fixedVersion": "3.5.8-r0+", "remediationCmd": "apk upgrade --no-cache openssl", "description": "Production SSL/TLS & post-quantum hybrid cryptographic protocol engine."}]'::jsonb),
  ('qs-plat-15', 'quarkshield.ai', 'os_runtime', 'Alpine Linux 3.22 (x86_64)', '/usr/bin/curl', 'curl', '8.22.0-r0', 'os_pkg', 'pkg:alpine/curl@8.22.0-r0', 'curl', false, 0, 'none', '[{"cveId": "CLEAN", "title": "Verified 0 Known Vulnerabilities", "cvssScore": 0.0, "severity": "low", "fixedVersion": "8.22.0-r0+", "remediationCmd": "apk upgrade --no-cache curl", "description": "Multiprotocol file and network transfer command-line tool."}]'::jsonb)
ON CONFLICT (id) DO NOTHING;


-- =========================================================================
-- FINAL CONSOLIDATED MIGRATIONS (run after all tables exist)
-- These re-apply ADD COLUMN IF NOT EXISTS for columns whose original ALTER
-- statements appear earlier in this file than the CREATE TABLE they target.
-- On a fresh database those early ALTERs are skipped (table not yet created);
-- repeating them here guarantees the columns exist. All are idempotent, so
-- existing databases are unaffected. Also adds columns used by the code that
-- were never defined anywhere (fleet_tokens/fleet_machines tenant_name,
-- license_key).
-- =========================================================================

-- git_scans (ALTER originally precedes its CREATE)
ALTER TABLE git_scans ADD COLUMN IF NOT EXISTS tenant_name VARCHAR(255);

-- admin_licenses (ALTERs originally precede its CREATE)
ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS customer_id VARCHAR(100);
ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS contact_name VARCHAR(255);
ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS contact_email VARCHAR(255);

-- tenant_users (auth columns; ALTERs originally precede its CREATE)
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS customer_id VARCHAR(100);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS salt VARCHAR(255);
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN DEFAULT false;

-- fleet_tokens / fleet_machines columns referenced by code but never defined
ALTER TABLE fleet_tokens ADD COLUMN IF NOT EXISTS tenant_name VARCHAR(255);
ALTER TABLE fleet_tokens ADD COLUMN IF NOT EXISTS license_key VARCHAR(255);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS tenant_name VARCHAR(255);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS license_key VARCHAR(255);

-- Public IP + geolocation for enrolled endpoints (BILL-7). The `ip` column holds the
-- agent's LOCAL interface address (192.168.x / 169.254.x — not geolocatable). The
-- server captures the PUBLIC egress IP from Cloudflare headers on each telemetry
-- report and resolves city/region/country via ip-api (QS_GEO_DISABLE=1 to skip).
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS public_ip VARCHAR(64);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS geo_city VARCHAR(120);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS geo_region VARCHAR(120);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS geo_country VARCHAR(4);
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS geo_updated_at TIMESTAMP WITH TIME ZONE;

-- Manual region override (DEF-40, superseded by Groups/DEF-42 — kept harmless).
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS region VARCHAR(16);

-- Workstation Groups (DEF-42): admin-managed named buckets (Engineering, Finance,
-- a region name, …). A machine's effective group = its explicit group_name override,
-- else its enrollment token's group tag (fleet_tokens.name), else 'Default'.
CREATE TABLE IF NOT EXISTS fleet_groups (
  id           VARCHAR(100) PRIMARY KEY,
  tenant_name  VARCHAR(255) NOT NULL,
  name         VARCHAR(120) NOT NULL,
  created_at   TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fleet_groups_tenant_name
  ON fleet_groups (LOWER(tenant_name), LOWER(name));
ALTER TABLE fleet_machines ADD COLUMN IF NOT EXISTS group_name VARCHAR(120);

-- Recurring pull schedules (DEF-41): admin-defined daily auto-pulls per tenant,
-- optionally scoped to a region. A server-side worker enqueues scan_and_sync for
-- the matching machines when the local (timezone) clock reaches hour:minute.
CREATE TABLE IF NOT EXISTS pull_schedules (
  id           VARCHAR(100) PRIMARY KEY,
  tenant_name  VARCHAR(255) NOT NULL,
  region       VARCHAR(16),            -- legacy (DEF-41); superseded by group_name
  group_name   VARCHAR(120),           -- NULL = all endpoints for the tenant
  hour         SMALLINT NOT NULL,      -- 0-23 in `timezone`
  minute       SMALLINT NOT NULL DEFAULT 0,
  timezone     VARCHAR(64) NOT NULL DEFAULT 'UTC',  -- IANA tz
  enabled      BOOLEAN NOT NULL DEFAULT true,
  last_run_at  TIMESTAMP WITH TIME ZONE,
  created_at   TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_pull_schedules_tenant ON pull_schedules(LOWER(tenant_name));
ALTER TABLE pull_schedules ADD COLUMN IF NOT EXISTS group_name VARCHAR(120);

-- TOTP 2FA recovery-code hashes (two_factor_secret already exists on both tables)
ALTER TABLE admin_users ADD COLUMN IF NOT EXISTS two_factor_recovery_codes TEXT;
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS two_factor_recovery_codes TEXT;

-- Cryptographic drift events (DEF-36): per-asset added/removed between scans of
-- the same machine, so posture changes are visible, not just daily aggregates.
CREATE TABLE IF NOT EXISTS fleet_drift_events (
  id VARCHAR(100) PRIMARY KEY,
  machine_id VARCHAR(100),
  tenant_name VARCHAR(255),
  change_type VARCHAR(20) NOT NULL,   -- added | removed
  asset_name VARCHAR(255),
  algorithm VARCHAR(100),
  is_vulnerable BOOLEAN DEFAULT false,
  detected_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_drift_machine ON fleet_drift_events(machine_id);
CREATE INDEX IF NOT EXISTS idx_drift_tenant ON fleet_drift_events(tenant_name);

-- Support tickets + attachments (Help/Feedback widget). Attachments store the
-- actual bytes so screenshots/logs are retained, not just filenames (DEF-48).
CREATE TABLE IF NOT EXISTS support_tickets (
  id VARCHAR(100) PRIMARY KEY,
  name VARCHAR(255),
  email VARCHAR(255) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  message TEXT NOT NULL,
  attachment_count INTEGER DEFAULT 0,
  status VARCHAR(50) DEFAULT 'open',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS support_ticket_attachments (
  id VARCHAR(100) PRIMARY KEY,
  ticket_id VARCHAR(100) NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
  filename VARCHAR(255),
  mime_type VARCHAR(100),
  size_bytes INTEGER,
  data_base64 TEXT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Password reset tokens (single-use, time-limited). Replaces the old
-- "forgot password immediately overwrites the password" behaviour.
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id VARCHAR(100) PRIMARY KEY,
  email VARCHAR(255) NOT NULL,
  token_hash VARCHAR(255) NOT NULL,
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  used BOOLEAN DEFAULT false,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_prt_token_hash ON password_reset_tokens(token_hash);

-- =========================================================================
-- STRIPE BILLING & PAYMENT INTEGRATION SCHEMA
-- =========================================================================
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS stripe_customer_id VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS stripe_subscription_id VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS stripe_price_id VARCHAR(100);
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS billing_interval VARCHAR(20) DEFAULT 'monthly';

CREATE TABLE IF NOT EXISTS pending_registrations (
  id VARCHAR(100) PRIMARY KEY,
  stripe_session_id VARCHAR(255) UNIQUE NOT NULL,
  email VARCHAR(255) NOT NULL,
  company_name VARCHAR(255) NOT NULL,
  contact_name VARCHAR(255),
  tier VARCHAR(50) NOT NULL,
  billing_interval VARCHAR(20) DEFAULT 'monthly',
  subdomain VARCHAR(100),
  status VARCHAR(50) DEFAULT 'pending', -- 'pending', 'completed', 'failed'
  failure_reason TEXT,
  result_client_id VARCHAR(100),
  result_license_key VARCHAR(255),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_pending_reg_session ON pending_registrations(stripe_session_id);

CREATE TABLE IF NOT EXISTS custom_checkout_invites (
  id VARCHAR(100) PRIMARY KEY,
  customer_name VARCHAR(255),
  customer_email VARCHAR(255) NOT NULL,
  description VARCHAR(500) NOT NULL,
  amount_cents INTEGER NOT NULL,
  recurring BOOLEAN DEFAULT false,
  billing_interval VARCHAR(20), -- 'month', 'year'
  checkout_url TEXT,
  stripe_session_id VARCHAR(255),
  status VARCHAR(50) DEFAULT 'created', -- 'created', 'sent', 'paid'
  email_subject VARCHAR(255),
  email_body TEXT,
  sent_at TIMESTAMP WITH TIME ZONE,
  paid_at TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_custom_invites_session ON custom_checkout_invites(stripe_session_id);

-- Enterprise PQC Assessment Leads
CREATE TABLE IF NOT EXISTS pqc_assessments (
  id VARCHAR(100) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  email VARCHAR(255) NOT NULL,
  company VARCHAR(255) NOT NULL,
  role VARCHAR(100),
  environment_size VARCHAR(100),
  interests JSONB,
  tier VARCHAR(50),
  utm_source VARCHAR(255),
  utm_medium VARCHAR(255),
  utm_campaign VARCHAR(255),
  status VARCHAR(50) DEFAULT 'new',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_pqc_assessments_email ON pqc_assessments(email);

-- ==================================================================-- SECURITY HARDENING (2026-10-07)
-- =========================================================================
-- Server-side session revocation: tokens issued before this timestamp are rejected.
ALTER TABLE admin_users  ADD COLUMN IF NOT EXISTS sessions_revoked_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE tenant_users ADD COLUMN IF NOT EXISTS sessions_revoked_at TIMESTAMP WITH TIME ZONE;

-- No silent default tenant: a write that omits tenant_name must fail, not land in a
-- real customer's tenant.
ALTER TABLE git_scans         ALTER COLUMN tenant_name DROP DEFAULT;
ALTER TABLE ci_security_gates ALTER COLUMN tenant_name DROP DEFAULT;
ALTER TABLE pki_connectors    ALTER COLUMN tenant_name DROP DEFAULT;
ALTER TABLE pqc_proxies       ALTER COLUMN tenant_name DROP DEFAULT;

-- QuarkShield never ran these proxies: 'running' and the 365-day certificate
-- expiry were written at creation, not measured. Neither is written any more, so
-- repeating this on every boot changes nothing after the first run.
ALTER TABLE pqc_proxies ALTER COLUMN status SET DEFAULT 'planned';
UPDATE pqc_proxies SET status = 'planned' WHERE status NOT IN ('planned', 'deployed');
UPDATE pqc_proxies SET cert_expiry = NULL WHERE cert_expiry IS NOT NULL;

-- Indexes on the tenant-scoped hot paths (every agent sync hits assets by machine_id).
CREATE INDEX IF NOT EXISTS idx_assets_machine        ON assets (machine_id);
CREATE INDEX IF NOT EXISTS idx_assets_tenant_lower   ON assets (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_machines_tenant_lower ON fleet_machines (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_machines_hw_uuid      ON fleet_machines (hardware_uuid);
CREATE INDEX IF NOT EXISTS idx_tokens_tenant_lower   ON fleet_tokens (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_tokens_token          ON fleet_tokens (token);
CREATE INDEX IF NOT EXISTS idx_commands_machine_stat ON fleet_commands (machine_id, status);
CREATE INDEX IF NOT EXISTS idx_licenses_key_upper    ON admin_licenses (UPPER(TRIM(license_key)));
CREATE INDEX IF NOT EXISTS idx_licenses_tenant_lower ON admin_licenses (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_gates_tenant_lower    ON ci_security_gates (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_pki_tenant_lower      ON pki_connectors (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_git_scans_tenant      ON git_scans (LOWER(tenant_name));
CREATE INDEX IF NOT EXISTS idx_tenant_users_email    ON tenant_users (LOWER(email));
CREATE INDEX IF NOT EXISTS idx_tenant_settings_key   ON tenant_settings (LOWER(tenant_name), key);
-- One account per (tenant, email) regardless of case. Lookups already use LOWER();
-- without this a second row with different casing could shadow the first.
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_users_ci ON tenant_users (LOWER(tenant_name), LOWER(email));

-- =========================================================================
-- THREAT & RISK GRAPH (Risk Assurance plan, Phase 1)
-- Derived tables (tr_*) are fully recomputed per tenant by lib/threatGraph/store.ts
-- from fleet / CBOM / SBOM / git / PKI / proxy data; relationships are inferred,
-- never entered manually. tenant_key = lowercase alphanumerics of the tenant name.
-- State tables (remediation state, context overrides, risk→control links, rebuild
-- runs) are NOT recomputed and survive every rebuild via stable object ids.
-- =========================================================================

-- Plan add-ons (e.g. 'risk_assurance' = Threat & Risk Graph + Continuous Monitoring + RMF)
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS plan_addons TEXT[] DEFAULT '{}';
ALTER TABLE admin_licenses ADD COLUMN IF NOT EXISTS plan_addons TEXT[] DEFAULT '{}';
-- Stripe subscription that pays for the Risk Assurance add-on (separate from the base plan subscription)
ALTER TABLE admin_clients ADD COLUMN IF NOT EXISTS risk_assurance_subscription_id VARCHAR(100);

CREATE TABLE IF NOT EXISTS tr_assets (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(300) NOT NULL,
  type VARCHAR(40) NOT NULL,
  name VARCHAR(500) NOT NULL,
  environment VARCHAR(40),
  criticality SMALLINT NOT NULL,
  data_classification VARCHAR(20) NOT NULL,
  internet_exposed BOOLEAN NOT NULL DEFAULT false,
  context_origin VARCHAR(20) NOT NULL DEFAULT 'inferred',
  source_table VARCHAR(60),
  source_id VARCHAR(300),
  data JSONB NOT NULL,
  PRIMARY KEY (tenant_key, id)
);

CREATE TABLE IF NOT EXISTS tr_relationships (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(700) NOT NULL,
  from_asset VARCHAR(300) NOT NULL,
  to_asset VARCHAR(300) NOT NULL,
  kind VARCHAR(40) NOT NULL,
  confidence VARCHAR(10) NOT NULL,
  rule_id VARCHAR(20) NOT NULL,
  data JSONB NOT NULL,
  first_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  last_seen TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_key, id)
);

-- Component / vulnerability / crypto-finding projections (node_type = component | vuln | crypto)
CREATE TABLE IF NOT EXISTS tr_nodes (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(400) NOT NULL,
  node_type VARCHAR(20) NOT NULL,
  asset_id VARCHAR(300) NOT NULL,
  data JSONB NOT NULL,
  PRIMARY KEY (tenant_key, id)
);
CREATE INDEX IF NOT EXISTS idx_tr_nodes_asset ON tr_nodes (tenant_key, asset_id);

CREATE TABLE IF NOT EXISTS tr_threats (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(400) NOT NULL,
  rule_id VARCHAR(20) NOT NULL,
  category VARCHAR(60) NOT NULL,
  asset_id VARCHAR(300) NOT NULL,
  likelihood SMALLINT NOT NULL,
  data JSONB NOT NULL,
  PRIMARY KEY (tenant_key, id)
);

CREATE TABLE IF NOT EXISTS tr_attack_paths (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(100) NOT NULL,
  entry_threat_id VARCHAR(400) NOT NULL,
  goal_asset_id VARCHAR(300) NOT NULL,
  path_risk SMALLINT NOT NULL,
  level VARCHAR(10) NOT NULL,
  data JSONB NOT NULL,
  PRIMARY KEY (tenant_key, id)
);

CREATE TABLE IF NOT EXISTS tr_risks (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(500) NOT NULL,
  asset_id VARCHAR(300) NOT NULL,
  threat_id VARCHAR(400) NOT NULL,
  attack_path_id VARCHAR(100),
  likelihood SMALLINT NOT NULL,
  impact SMALLINT NOT NULL,
  inherent_score SMALLINT NOT NULL,
  residual_score SMALLINT NOT NULL,
  level VARCHAR(10) NOT NULL,
  priority INTEGER NOT NULL,
  data JSONB NOT NULL,
  PRIMARY KEY (tenant_key, id)
);

CREATE TABLE IF NOT EXISTS tr_remediations (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(500) NOT NULL,
  action_type VARCHAR(30) NOT NULL,
  asset_id VARCHAR(300) NOT NULL,
  breaks_paths INTEGER NOT NULL DEFAULT 0,
  data JSONB NOT NULL,
  PRIMARY KEY (tenant_key, id)
);

-- STRIDE / ATT&CK / kill-chain tags on core objects (PASTA and others attach the same way)
CREATE TABLE IF NOT EXISTS tr_framework_tags (
  tenant_key VARCHAR(255) NOT NULL,
  object_type VARCHAR(20) NOT NULL,
  object_id VARCHAR(500) NOT NULL,
  framework VARCHAR(20) NOT NULL,
  ref VARCHAR(60) NOT NULL,
  rule_id VARCHAR(20),
  rationale TEXT,
  PRIMARY KEY (tenant_key, object_type, object_id, framework, ref)
);
CREATE INDEX IF NOT EXISTS idx_tr_tags_ref ON tr_framework_tags (tenant_key, framework, ref);

-- ---- Persistent state (survives rebuilds) ----
CREATE TABLE IF NOT EXISTS tr_remediation_state (
  tenant_key VARCHAR(255) NOT NULL,
  id VARCHAR(500) NOT NULL,
  owner VARCHAR(255),
  target_date DATE,
  status VARCHAR(20) NOT NULL DEFAULT 'open', -- open | in_progress | done | verified | risk_accepted
  notes TEXT,
  updated_by VARCHAR(255),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_key, id)
);

-- Admin corrections to INFERRED context only (criticality / classification / environment).
-- Relationships are never entered manually.
CREATE TABLE IF NOT EXISTS tr_context_overrides (
  tenant_key VARCHAR(255) NOT NULL,
  asset_id VARCHAR(300) NOT NULL,
  criticality SMALLINT,
  data_classification VARCHAR(20),
  environment VARCHAR(40),
  updated_by VARCHAR(255),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_key, asset_id)
);

-- RMF / MGC attach point: risk → NIST SP 800-53 control (populated in the RMF phase).
CREATE TABLE IF NOT EXISTS tr_risk_controls (
  tenant_key VARCHAR(255) NOT NULL,
  risk_id VARCHAR(500) NOT NULL,
  control_ref VARCHAR(40) NOT NULL,          -- e.g. SC-8, SI-2, IA-5(1)
  framework VARCHAR(40) NOT NULL DEFAULT 'nist-800-53r5',
  project_id VARCHAR(100),
  origin VARCHAR(20) NOT NULL DEFAULT 'rule',
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_key, risk_id, control_ref, framework)
);

-- Every rebuild is recorded: the time series that Continuous Monitoring trends and alerts on.
CREATE TABLE IF NOT EXISTS tr_rebuild_runs (
  id VARCHAR(100) PRIMARY KEY,
  tenant_key VARCHAR(255) NOT NULL,
  tenant_name VARCHAR(255),
  trigger VARCHAR(40) NOT NULL,
  status VARCHAR(20) NOT NULL,                -- success | error
  stats JSONB,
  error TEXT,
  started_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  finished_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_tr_runs_tenant ON tr_rebuild_runs (tenant_key, started_at DESC);

-- =========================================================================
-- EXPLOITATION-LIKELIHOOD INTELLIGENCE (shared reference data, not tenant data)
-- CISA Known Exploited Vulnerabilities + FIRST EPSS, synced daily by
-- lib/threatIntel/feeds.ts. Used ONLY to adjust likelihood in the Threat & Risk
-- Graph — never impact, never IOC/actor matching.
-- =========================================================================
CREATE TABLE IF NOT EXISTS ti_kev (
  cve_id VARCHAR(40) PRIMARY KEY,
  vendor VARCHAR(255),
  product VARCHAR(255),
  vulnerability_name VARCHAR(500),
  date_added DATE,
  due_date DATE,
  ransomware_use BOOLEAN NOT NULL DEFAULT false,   -- knownRansomwareCampaignUse = 'Known'
  short_description TEXT,
  required_action TEXT,
  cwes TEXT[] DEFAULT '{}',
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ti_epss (
  cve_id VARCHAR(40) PRIMARY KEY,
  epss REAL NOT NULL,          -- probability of exploitation activity in the next 30 days
  percentile REAL NOT NULL,
  score_date DATE
);

CREATE TABLE IF NOT EXISTS ti_feed_runs (
  id VARCHAR(100) PRIMARY KEY,
  feed VARCHAR(20) NOT NULL,   -- kev | epss
  status VARCHAR(20) NOT NULL, -- running | success | error
  source VARCHAR(500),
  records INTEGER,
  feed_version VARCHAR(100),   -- KEV catalogVersion / EPSS model+score date
  sha256 VARCHAR(64),
  error TEXT,
  started_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  finished_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_ti_feed_runs_feed ON ti_feed_runs (feed, started_at DESC);

-- =========================================================================
-- TENANT ATTRIBUTION BACKFILL (generic — names no tenant)
-- Older rows were written before every enrollment token carried a tenant, and the
-- code used to make up for it with per-tenant name matching in queries. That matching
-- is gone: every tenant is matched by its own name only. These idempotent statements
-- give the old rows a proper tenant_name instead, using only relationships that hold
-- for every tenant (licence -> token -> machine -> asset).
-- =========================================================================

-- 1. A token with no tenant takes the tenant of the licence it was issued under.
UPDATE fleet_tokens t
SET tenant_name = l.tenant_name
FROM admin_licenses l
WHERE COALESCE(t.tenant_name, '') = ''
  AND COALESCE(t.license_key, '') <> ''
  AND UPPER(TRIM(l.license_key)) = UPPER(TRIM(t.license_key))
  AND COALESCE(l.tenant_name, '') <> '';

-- 2. Otherwise it takes the tenant of the machines enrolled with it, when they all agree.
UPDATE fleet_tokens t
SET tenant_name = s.tenant_name
FROM (
  SELECT token_id, MIN(tenant_name) AS tenant_name
  FROM fleet_machines
  WHERE COALESCE(tenant_name, '') <> '' AND token_id IS NOT NULL
  GROUP BY token_id
  HAVING COUNT(DISTINCT LOWER(regexp_replace(tenant_name, '[^a-zA-Z0-9]', '', 'g'))) = 1
) s
WHERE t.id = s.token_id AND COALESCE(t.tenant_name, '') = '';

-- 3. A machine with no tenant takes its enrollment token's tenant.
UPDATE fleet_machines m
SET tenant_name = t.tenant_name
FROM fleet_tokens t
WHERE m.token_id = t.id
  AND COALESCE(m.tenant_name, '') = ''
  AND COALESCE(t.tenant_name, '') <> '';

-- 4. An asset or drift event with no tenant takes its machine's tenant.
UPDATE assets a
SET tenant_name = m.tenant_name
FROM fleet_machines m
WHERE a.machine_id = m.id
  AND COALESCE(a.tenant_name, '') = ''
  AND COALESCE(m.tenant_name, '') <> '';

UPDATE fleet_drift_events d
SET tenant_name = m.tenant_name
FROM fleet_machines m
WHERE d.machine_id = m.id
  AND COALESCE(d.tenant_name, '') = ''
  AND COALESCE(m.tenant_name, '') <> '';

-- 5. One spelling per tenant. A row whose tenant_name is a spelling variant of exactly
--    one registered client (same letters and digits as its name or display name, e.g.
--    "Acme Corp" for client "acmecorp") is rewritten to that client's name. A variant
--    that could mean two clients is left alone.
UPDATE fleet_tokens x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')));

UPDATE fleet_machines x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')));

UPDATE assets x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')));

UPDATE fleet_drift_events x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')));

UPDATE git_scans x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')));

-- Licences too. Licence screens and entitlement match a licence to its tenant by name
-- only, so a licence filed under the client's display name ("Acme Corp Ltd" for client
-- "acme") would drop out of that tenant's portal. The licence KEY is not touched: its
-- signature covers the tenant embedded in the key string, not this column.
UPDATE admin_licenses x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')));

-- Daily snapshots are unique per (tenant_name, snapshot_date): skip a variant row when
-- the tenant already has a snapshot for that date.
UPDATE fleet_daily_snapshots x
SET tenant_name = UPPER(c.name)
FROM admin_clients c
WHERE COALESCE(x.tenant_name, '') <> ''
  AND LOWER(x.tenant_name) <> LOWER(c.name)
  AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
        LOWER(regexp_replace(c.name, '[^a-zA-Z0-9]', '', 'g')),
        NULLIF(LOWER(regexp_replace(COALESCE(c.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), ''))
  AND NOT EXISTS (
        SELECT 1 FROM admin_clients c2
        WHERE c2.id <> c.id
          AND LOWER(regexp_replace(x.tenant_name, '[^a-zA-Z0-9]', '', 'g')) IN (
                LOWER(regexp_replace(c2.name, '[^a-zA-Z0-9]', '', 'g')),
                NULLIF(LOWER(regexp_replace(COALESCE(c2.display_name, ''), '[^a-zA-Z0-9]', '', 'g')), '')))
  AND NOT EXISTS (
        SELECT 1 FROM fleet_daily_snapshots y
        WHERE y.id <> x.id AND y.snapshot_date = x.snapshot_date
          AND LOWER(y.tenant_name) = LOWER(c.name));

-- The CLM license: one row per tenant. Separate from endpoint license keys and plan
-- add-ons. Platform staff grant and change it; the tenant reads it. "Expired" is not a
-- stored status: it follows from expires_at.
CREATE TABLE IF NOT EXISTS clm_licenses (
  tenant_name  VARCHAR(255) PRIMARY KEY,                    -- canonical lowercase
  plan         VARCHAR(20) NOT NULL,                        -- pilot | production
  status       VARCHAR(20) NOT NULL,                        -- active | suspended | revoked (always set by the server)
  max_bindings INTEGER NOT NULL,
  max_devices  INTEGER NOT NULL,
  starts_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at   TIMESTAMP WITH TIME ZONE NOT NULL,
  note         TEXT NOT NULL DEFAULT '',
  granted_by   TEXT NOT NULL,
  granted_at   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_by   TEXT NOT NULL,
  updated_at   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
