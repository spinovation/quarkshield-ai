-- Canonicalize tenant_name / tenant_key casing to the lowercase canonical form.
--
-- WHY: several asset-write paths used to force .toUpperCase() on the tenant key
-- (fleetController enrollment-token create, pki/proxy/git connectors, CI gate),
-- while the authoritative records (admin_clients.name, tenant_users.tenant_name)
-- are lowercase. That forked tenants into two casings in stored data
-- (e.g. SPINOVATIONCORP vs spinovationcorp, AMBEROON vs amberoon). All reads and
-- access checks are case-insensitive (SQL LOWER(), auth normTenant()), so this was
-- cosmetic, never a functional/security split -- but it is confusing and should be
-- one value. The ingest side is fixed in the same change (writers now .toLowerCase());
-- this cleans the rows already stored.
--
-- NOT touched: license_key strings (their signatures recompute from the key itself,
-- not from the tenant_name column), display_name, and e-mail subjects.
--
-- SAFE to re-run (idempotent): every statement is guarded by "<> LOWER(...)", so a
-- clean DB is a no-op. One transaction; ON_ERROR_STOP rolls the whole thing back.
-- Run against the central DB:
--   docker exec -i pqc-scanner-db psql -U postgres -d quarkshield_scanner < canonicalize-tenant-casing.sql

\set ON_ERROR_STOP on
BEGIN;

-- ---- Before: every distinct non-lowercase tenant value still present ----
SELECT 'assets' AS tbl, tenant_name AS value, COUNT(*) AS rows
FROM assets WHERE tenant_name <> LOWER(tenant_name) GROUP BY tenant_name
UNION ALL SELECT 'fleet_machines', tenant_name, COUNT(*)
FROM fleet_machines WHERE tenant_name <> LOWER(tenant_name) GROUP BY tenant_name
ORDER BY 1, 2;

-- ===== 1) fleet_daily_snapshots: UNIQUE(tenant_name, snapshot_date) =====
-- A blind lowercase would collide where both casings have a snapshot for the same
-- date. Drop the non-canonical duplicate (the lowercase row for that date is the
-- canonical one and is kept), then relabel the remaining non-colliding rows.
DELETE FROM fleet_daily_snapshots u
WHERE u.tenant_name <> LOWER(u.tenant_name)
  AND EXISTS (
    SELECT 1 FROM fleet_daily_snapshots l
    WHERE l.tenant_name = LOWER(u.tenant_name)
      AND l.snapshot_date = u.snapshot_date
  );

UPDATE fleet_daily_snapshots SET tenant_name = LOWER(tenant_name)
WHERE tenant_name <> LOWER(tenant_name);

-- ===== 2) Tables keyed only by id (no composite UNIQUE on tenant_name): =====
-- a straight relabel can never collide.
UPDATE admin_licenses    SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE assets            SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE ci_security_gates SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE fleet_drift_events SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE fleet_machines    SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE fleet_tokens      SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE git_scans         SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE pki_connectors    SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE pki_synced_assets SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE pqc_proxies       SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE sbom_components   SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE service_tokens    SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);

-- tr_rebuild_runs carries both columns; normalize each.
UPDATE tr_rebuild_runs   SET tenant_name = LOWER(tenant_name) WHERE tenant_name <> LOWER(tenant_name);
UPDATE tr_rebuild_runs   SET tenant_key  = LOWER(tenant_key)  WHERE tenant_key  <> LOWER(tenant_key);

-- ---- After: should be zero rows ----
SELECT 'assets_remaining_mixed' AS check, COUNT(*) AS rows
FROM assets WHERE tenant_name <> LOWER(tenant_name);

COMMIT;
