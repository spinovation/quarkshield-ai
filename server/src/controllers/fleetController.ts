import { Request, Response } from 'express';
import pool from '../config/db';
import crypto from 'crypto';
import { cbomComponent, cbomSignature } from '../lib/cyclonedx';
import { sanitizeHostModuleReport, moduleDetailFor, systemModuleDetailFor, isSystemAttributable, SYSTEM_ATTRIBUTION_EVIDENCE } from '../lib/hostCryptoModules';
import { maybeSendAlert } from '../lib/alerts';
import { canAccessTenant, resolveWriteTenant, superNeedsGrant, denyUnscoped } from '../middleware/auth';
import { getTenantAggregates, totalsOf } from '../lib/tenantAggregates';
import { geoLocateMachine } from '../lib/downloadTracker';
import { validateProbeTargets, MAX_TARGETS_PER_COMMAND } from '../utils/probeTargets';
import { classifyPurpose } from '../lib/threatGraph/cryptoPurpose';
import { isProbeOnlyUpload, supersededBy, tallyMachineRisk } from '../lib/probeUpload';
import { canonicalizeAlgorithmLabel } from '../lib/algorithmLabel';
import { loadAgentRelease, upgradeStateFor, cmpAgentVersion, AgentRelease } from '../lib/agentRelease';
import { withUpgradeState, UPGRADE_IN_FLIGHT_MIN } from '../lib/agentUpgradeState';
import { ingestAgentCertificates, withInventoryLock, deleteUnlocatedCerts } from '../lib/certInventoryStore';

// A machine's effective group: explicit override, else its enrollment token tag, else Default.
// Requires the query to alias fleet_machines as m and LEFT JOIN fleet_tokens as t.
const EFFECTIVE_GROUP = "COALESCE(NULLIF(m.group_name, ''), NULLIF(t.name, ''), 'Default')";

// ==========================================
// 1. FLEET TOKENS
// ==========================================

export const getEffectiveTenant = (req: Request): string | null => {
  if (req.query.tenant && typeof req.query.tenant === 'string' && req.query.tenant !== 'all') {
    return req.query.tenant.toLowerCase().trim();
  }
  const headerTenant = req.headers['x-tenant-id'] || req.headers['x-tenant-slug'];
  if (headerTenant && typeof headerTenant === 'string' && headerTenant !== 'all') {
    return headerTenant.toLowerCase().trim();
  }
  const host = (req.headers.host || '').toLowerCase().split(':')[0];
  if (host.includes('.quarkshield.ai') && !host.startsWith('www.') && !host.startsWith('scanner.') && host !== 'quarkshield.ai') {
    const sub = host.split('.')[0];
    if (sub && sub !== 'api') return sub;
  }
  return null;
};

export const getFleetTokens = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    let query = `
      SELECT 
        t.id, 
        t.name, 
        t.token, 
        t.status, 
        t.last_sync as "lastSync", 
        t.created_at as "createdAt",
        COUNT(m.id)::int as "machineCount"
      FROM fleet_tokens t
      LEFT JOIN fleet_machines m ON m.token_id = t.id
    `;
    const params: any[] = [];
    if (tenant) {
      // SECURITY: EXACT tenant match only. A `%tenant%` substring (plus the old
      // `OR t.name LIKE`) leaked other tenants' secret enrollment tokens to any tenant
      // whose slug was a substring of theirs.
      params.push(tenant);
      query += ` WHERE LOWER(COALESCE(t.tenant_name, '')) = LOWER($1)`;
    }
    query += `
      GROUP BY t.id, t.name, t.token, t.status, t.last_sync, t.created_at
      ORDER BY t.created_at DESC;
    `;
    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (err: any) {
    console.error('Error fetching fleet tokens:', err);
    res.status(500).json({ error: 'Failed to retrieve fleet tokens.' });
  }
};

export const createFleetToken = async (req: Request, res: Response) => {
  try {
    const { name, tenantName, licenseKey } = req.body;
    if (!name || !name.trim()) {
      return res.status(400).json({ error: 'Fleet group/token name is required.' });
    }

    const id = crypto.randomUUID();
    const token = `pqc_agent_${crypto.randomBytes(20).toString('hex')}`;

    // SECURITY: never trust body `tenantName` for a non-super session — resolveWriteTenant
    // pins it to the session's own tenant, so a tenant cannot mint an active enrollment
    // token scoped to another tenant (which would poison that tenant's fleet/seat count).
    let assignedTenant = resolveWriteTenant(req, tenantName).trim();
    let assignedLicense = (licenseKey || '').trim();

    if (!assignedTenant) assignedTenant = (getEffectiveTenant(req) || '').trim();
    // An enrollment token decides which tenant every device enrolled with it lands in.
    // It is never guessed from the token's own NAME (a token called like another tenant
    // would feed that tenant's inventory): no tenant, no token.
    if (!assignedTenant) {
      return res.status(400).json({ error: 'A tenant is required to create an enrollment token.' });
    }
    // Store the tenant key in its canonical lowercase form (matching admin_clients.name
    // and tenant_users.tenant_name). Every machine/asset/SBOM an agent reports with this
    // token inherits this value, so uppercasing it here used to fork a tenant into two
    // casings (e.g. SPINOVATIONCORP vs spinovationcorp). Reads/access are case-insensitive
    // (LOWER()/normTenant), and the license key below re-uppercases on its own.
    assignedTenant = assignedTenant.toLowerCase();

    if (!assignedLicense) {
      try {
        const licRes = await pool.query(
          "SELECT license_key FROM admin_licenses WHERE LOWER(tenant_name) = LOWER($1) AND status = 'active' ORDER BY created_at DESC LIMIT 1",
          [assignedTenant]
        );
        if (licRes.rowCount && licRes.rows[0].license_key) {
          assignedLicense = licRes.rows[0].license_key;
        }
      } catch (e) {
        // ignore
      }
      if (!assignedLicense) {
        // No real license for this tenant: record a non-credential placeholder. (A
        // hardcoded real key used to be substituted here and was accepted by ingest.)
        assignedLicense = `QS-TENANT-${assignedTenant.toUpperCase()}-ACTIVE`;
      }
    }

    const queryText = `
      INSERT INTO fleet_tokens (id, name, token, status, tenant_name, license_key)
      VALUES ($1, $2, $3, 'active', $4, $5)
      RETURNING id, name, token, status, tenant_name as "tenantName", license_key as "licenseKey", created_at as "createdAt";
    `;
    const result = await pool.query(queryText, [id, name.trim(), token, assignedTenant, assignedLicense]);
    // DEF-42: surface this token's group tag in the tenant's Groups list.
    try { await ensureGroupRow(assignedTenant, name.trim()); } catch { /* non-fatal */ }
    res.status(201).json({ ...result.rows[0], machineCount: 0 });
  } catch (err: any) {
    console.error('Error creating fleet token:', err);
    if (err.code === '23505') {
      return res.status(400).json({ error: 'A fleet token with this name already exists.' });
    }
    res.status(500).json({ error: 'Failed to register fleet token.' });
  }
};

export const revokeFleetToken = async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const owner = await pool.query('SELECT tenant_name, name FROM fleet_tokens WHERE id = $1', [id]);
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant_name)) {
      return res.status(404).json({ error: 'Fleet token not found.' });
    }
    const result = await pool.query('DELETE FROM fleet_tokens WHERE id = $1 RETURNING id', [id]);
    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Fleet token not found.' });
    }
    res.json({ success: true, id });
  } catch (err: any) {
    console.error('Error revoking fleet token:', err);
    res.status(500).json({ error: 'Failed to revoke token.' });
  }
};

// ==========================================
// 2. FLEET MACHINES DIRECTORY
// ==========================================

export const getFleetMachines = async (req: Request, res: Response) => {
  try {
    // Platform session without the tenant's support-access grant: per-tenant aggregates
    // only — never host rows (hostname / IP / geo / licence-per-host).
    if (superNeedsGrant(req)) {
      const tenants = await getTenantAggregates(req.supportScope?.tenant);
      return res.json({
        aggregateOnly: true,
        supportAccessRequired: true,
        tenant: req.supportScope?.tenant || null,
        tenants,
        totals: totalsOf(tenants),
        machines: [],
      });
    }
    const tenant = getEffectiveTenant(req);
    // Host rows are always one tenant's. No tenant scope → refuse, never the whole fleet.
    if (!tenant) return denyUnscoped(res);
    let query = `
      SELECT 
        m.id,
        m.hostname,
        m.os,
        m.arch,
        m.ip,
        m.public_ip as "publicIp",
        m.geo_city as "geoCity",
        m.geo_region as "geoRegion",
        m.geo_country as "geoCountry",
        ${EFFECTIVE_GROUP} as "group",
        m.agent_version as "agentVersion",
        -- DEF-37: a machine with no telemetry for > 30 min is reported offline
        -- (nothing else ever transitions it back to offline after ingest).
        CASE WHEN m.last_seen < NOW() - INTERVAL '30 minutes' THEN 'offline' ELSE m.status END as "status",
        m.risk_level as "riskLevel",
        m.quantum_risk_score as "quantumRiskScore",
        m.asset_count as "assetCount",
        m.vulnerable_count as "vulnerableCount",
        m.last_seen as "lastSeen",
        m.created_at as "createdAt",
        t.id as "tokenId",
        t.name as "groupName",
        COALESCE(NULLIF(m.tenant_name, ''), NULLIF(t.tenant_name, ''), t.name, 'Default Fleet') as "tenantName",
        COALESCE(NULLIF(m.license_key, ''), NULLIF(t.license_key, ''), '') as "licenseKey"
      FROM fleet_machines m
      LEFT JOIN fleet_tokens t ON m.token_id = t.id
    `;
    const params: any[] = [];
    if (tenant) {
      // SECURITY: EXACT tenant match (was `%tenant%` substring → cross-tenant machine leak).
      // No per-tenant aliases: every tenant is matched by its own name, nothing else.
      params.push(tenant);
      query += ` WHERE (LOWER(COALESCE(m.tenant_name, '')) = LOWER($1) OR LOWER(COALESCE(t.tenant_name, '')) = LOWER($1))`;
    }
    query += ` ORDER BY m.last_seen DESC;`;
    const result = await pool.query(query, params);

    // Push-upgrade: tell the console which endpoints are behind the published
    // release and whether each can upgrade itself (see lib/agentUpgradeState.ts).
    res.json(await withUpgradeState(result.rows));
  } catch (err: any) {
    console.error('Error fetching fleet machines:', err);
    res.status(500).json({ error: 'Failed to retrieve fleet machines.' });
  }
};

export const deleteFleetMachine = async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const owner = await pool.query(
      `SELECT COALESCE(NULLIF(m.tenant_name, ''), NULLIF(t.tenant_name, ''), t.name) AS tenant
         FROM fleet_machines m LEFT JOIN fleet_tokens t ON m.token_id = t.id
        WHERE m.id = $1`,
      [id]
    );
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant)) {
      return res.status(404).json({ error: 'Fleet machine not found.' });
    }
    await pool.query('DELETE FROM assets WHERE machine_id = $1', [id]);
    await withInventoryLock(owner.rows[0].tenant, async db => {
      await db.query('DELETE FROM pki_cert_sightings WHERE machine_id = $1', [id]);
      await deleteUnlocatedCerts(db, owner.rows[0].tenant);
    });
    const result = await pool.query('DELETE FROM fleet_machines WHERE id = $1 RETURNING id', [id]);
    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Fleet machine not found.' });
    }
    res.json({ success: true, id });
  } catch (err: any) {
    console.error('Error deleting fleet machine:', err);
    res.status(500).json({ error: 'Failed to delete fleet machine.' });
  }
};

// ==========================================
// 3. CYCLONEDX 1.6+ CBOM GENERATOR
// ==========================================

export const getFleetCBOM = async (req: Request, res: Response) => {
  try {
    const effectiveTenant = (req.query.tenant && req.query.tenant !== 'all') ? String(req.query.tenant) : getEffectiveTenant(req);
    // A CBOM is always one tenant's. No tenant scope → refuse, never every tenant's assets.
    if (!effectiveTenant) return denyUnscoped(res);
    const { machine_id, attestation, cdxa, source } = req.query;
    const isAttested = attestation === 'true' || cdxa === 'true';
    let query = `
      SELECT 
        a.id, a.type, a.name, a.path, a.algorithm, a.key_size, a.hash_algorithm, a.purpose,
        a.crypto_module, a.crypto_module_evidence, a.crypto_module_detail,
        a.is_vulnerable, a.risk_level, a.status, a.description,
        a.recommendation, a.explainer, a.compliance_violations, a.created_at,
        a.machine_id, a.source, a.source_ref as "sourceRef",
        COALESCE(m.hostname, a.source_ref, 'Remote Asset') as hostname,
        m.os, m.arch,
        COALESCE(a.tenant_name, m.tenant_name, t.tenant_name, t.name, 'Default Fleet') as "tenantName",
        COALESCE(m.license_key, t.license_key, '') as "licenseKey"
      FROM assets a
      LEFT JOIN fleet_machines m ON a.machine_id = m.id
      LEFT JOIN fleet_tokens t ON m.token_id = t.id
    `;
    const values: any[] = [];
    const conditions: string[] = [];

    if (machine_id && machine_id !== 'all') {
      values.push(machine_id);
      conditions.push(`(a.machine_id = $${values.length} OR m.hostname = $${values.length})`);
    }

    if (effectiveTenant) {
      // SECURITY: EXACT tenant match (was `%tenant%` ILIKE → cross-tenant CBOM/asset leak);
      // dropped the `t.name ILIKE` arm. No per-tenant aliases.
      values.push(effectiveTenant);
      conditions.push(`(LOWER(COALESCE(a.tenant_name, m.tenant_name, '')) = LOWER($${values.length}))`);
    }

    if (source && source !== 'all') {
      values.push(source);
      conditions.push(`a.source = $${values.length}`);
    }

    if (conditions.length > 0) {
      query += ` WHERE ` + conditions.join(' AND ');
    }

    query += ` ORDER BY a.is_vulnerable DESC, a.created_at DESC`;

    const result = await pool.query(query, values);
    const rows = result.rows;

    const totalAssets = rows.length;
    const vulnerableAssets = rows.filter(r => r.is_vulnerable).length;
    const pqcReadyAssets = totalAssets - vulnerableAssets;
    const conformanceScore = totalAssets > 0 ? parseFloat((pqcReadyAssets / totalAssets).toFixed(2)) : 1.0;
    const requestedTenant = effectiveTenant && effectiveTenant !== 'all' ? String(effectiveTenant).toUpperCase() : null;
    const tenantName = requestedTenant || (rows.length > 0 && rows[0].tenantName ? rows[0].tenantName : 'Enterprise Fleet');
    const timestamp = new Date().toISOString();
    const serialNumber = `urn:uuid:${crypto.randomUUID()}`;

    const cbom: any = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      serialNumber,
      version: 1,
      metadata: {
        timestamp,
        tools: {
          components: [
            {
              type: "application",
              author: "QuarkShield Security",
              name: "desktop-pqc-scanner",
              version: "2.0.0"
            }
          ]
        },
        component: {
          type: "platform",
          name: machine_id && rows.length > 0 ? `Endpoint: ${rows[0].hostname || machine_id}` : `Enterprise Cryptographic Assets - ${tenantName}`,
          description: "Cryptographic Bill of Materials (CBOM) generated by QuarkShield Native Scanner"
        },
        manufacture: {
          name: "QuarkShield.AI",
          url: "https://quarkshield.ai"
        }
      },
      components: rows.map(r => cbomComponent({
        id: r.id,
        name: r.name,
        algorithm: r.algorithm,
        keySize: r.key_size,
        hashAlgorithm: r.hash_algorithm,
        purpose: r.purpose,
        cryptoModule: r.crypto_module,
        cryptoModuleEvidence: r.crypto_module_evidence,
        cryptoModuleDetail: r.crypto_module_detail,
        isVulnerable: r.is_vulnerable,
        assetKind: r.type,
        status: r.status,
        riskLevel: r.risk_level,
        recommendation: r.recommendation,
        explainer: r.explainer,
        path: r.path,
        hostname: r.hostname,
        os: r.os,
        source: r.source || 'endpoint',
        sourceRef: r.sourceRef || r.hostname || 'Workstation',
        complianceViolations: r.compliance_violations || [],
        tenant: r.tenantName || tenantName,
      }))
    };

    // Attach CycloneDX 1.6 CDXA Attestation Declarations and Post-Quantum Signature Block
    if (isAttested) {
      const canonicalPayload = JSON.stringify({
        serialNumber: cbom.serialNumber,
        timestamp,
        componentCount: totalAssets,
        vulnerableCount: vulnerableAssets,
        pqcReadyCount: pqcReadyAssets,
        tenant: tenantName
      });
      cbom.declarations = {
        assessors: [
          {
            "bom-ref": "assessor-quarkshield-engine",
            thirdParty: false,
            organization: {
              name: "QuarkShield AI Inc.",
              url: ["https://quarkshield.ai"],
              contacts: [
                {
                  name: "Cryptographic Assurance Desk",
                  email: "support@quarkshield.ai"
                }
              ]
            }
          }
        ],
        targets: {
          organizations: [
            {
              name: String(tenantName)
            }
          ]
        },
        affirmation: {
          statement: "The undersigned affirms that the cryptographic inventory, algorithm classifications, and quantum threat assessments contained herein have been audited in strict adherence to NIST SP 800-218 (SSDF), NSA CNSA 2.0, and NIST FIPS 203/204/205 post-quantum standards.",
          signatories: [
            {
              name: "QuarkShield Automated Audit Engine",
              role: "Chief Cryptographer & PQC Auditor",
              organization: {
                name: "QuarkShield.AI"
              }
            }
          ]
        },
        claims: [
          {
            "bom-ref": "claim-pqc-readiness",
            target: "urn:quarkshield:cbom:inventory",
            predicate: "Continuous cryptographic asset discovery, key length validation, and Shor's algorithm threat evaluation.",
            mitigationStrategies: [
              "Replace classical RSA and ECC asymmetric keys with ML-KEM-768 (NIST FIPS 203) and ML-DSA-65 (NIST FIPS 204) per CNSA 2.0 timelines.",
              "Route external and perimeter TLS endpoints through QuarkShield Hybrid Quantum TLS Reverse Proxy (X25519MLKEM768)."
            ]
          },
          {
            "bom-ref": "claim-ssdf-supplychain",
            target: "urn:quarkshield:cbom:supplychain",
            predicate: "Software supply chain cryptographic bill of materials audited across deployed endpoints and remote Git repositories in accordance with NIST SP 800-218."
          }
        ],
        attestations: [
          {
            summary: "QuarkShield Post-Quantum Cryptographic Readiness & Supply-Chain Attestation (CDXA)",
            assessor: "assessor-quarkshield-engine",
            requirements: [
              {
                identifier: "NIST-FIPS-203",
                title: "Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)",
                text: "Evaluates public key encryption and key establishment mechanisms against quantum threats."
              },
              {
                identifier: "NIST-FIPS-204",
                title: "Module-Lattice-Based Digital Signature Standard (ML-DSA)",
                text: "Evaluates digital signature schemes and code-signing infrastructure against quantum threats."
              },
              {
                identifier: "NSA-CNSA-2.0",
                title: "Commercial National Security Algorithm Suite 2.0",
                text: "Audits compliance with National Security Agency timelines for quantum-resistant algorithm deployment."
              },
              {
                identifier: "NIST-SP-800-218",
                title: "Secure Software Development Framework (SSDF v1.1)",
                text: "Validates software supply chain security and cryptographic asset provenance."
              }
            ],
            conformance: {
              score: conformanceScore,
              rationale: `Cryptographic audit of ${totalAssets} assets (${vulnerableAssets} Shor-vulnerable classical, ${pqcReadyAssets} post-quantum ready/hybrid). Migration roadmap established in QuarkShield Mosca Migration Engine.`
            }
          }
        ]
      };

      cbom.signature = cbomSignature(canonicalPayload, timestamp);
    }

    res.json(cbom);
  } catch (err: any) {
    console.error('Error generating fleet CBOM:', err);
    res.status(500).json({ error: 'Failed to generate CycloneDX CBOM.' });
  }
};

// ==========================================
// 4. 1-CLICK FLEET INSTALLER SCRIPT
// ==========================================

export const getInstallerScript = async (req: Request, res: Response) => {
  const host = req.get('host') || 'localhost:5050';
  const proto = req.protocol === 'https' || req.get('x-forwarded-proto') === 'https' ? 'https' : 'http';
  const serverUrl = `${proto}://${host}`;
  // SECURITY: this value is interpolated into a shell script served to `curl | sudo bash`.
  // Strip to the token charset so no shell metacharacter (;, $, `, ", space, newline…) can
  // survive — otherwise ?token=... is a root remote-code-execution vector.
  const queryToken = (req.query.token as string || req.query.t as string || req.query.license as string || req.query.l as string || req.query.key as string || '')
    .trim().replace(/[^A-Za-z0-9_-]/g, '').slice(0, 128);

  const script = `#!/bin/sh
# QuarkShield.ai Post-Quantum Cryptography Fleet Scanner - Automated Installer
# Universal POSIX deployment script for Linux & macOS endpoints

set -e

SERVER_URL="${serverUrl}"
TOKEN="${queryToken}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --token|-t|--license|-l|--key|-k) TOKEN="$2"; shift 2;;
    --server|-s) SERVER_URL="$2"; shift 2;;
    *) shift 1;;
  esac
done

# Check environment variable fallbacks
if [ -z "$TOKEN" ]; then
  TOKEN="\${QUARKSHIELD_TOKEN:-\${FLEET_TOKEN:-\${QUARKSHIELD_LICENSE:-\${LICENSE_KEY:-}}}}"
fi

# If interactive terminal and token is still missing, prompt user
# (/dev/tty can look readable with no controlling terminal, so try opening it.)
if [ -z "$TOKEN" ] && (exec </dev/tty) 2>/dev/null; then
  echo "=================================================="
  echo " 🛡️ QuarkShield.ai Host PQC Discovery Setup"
  echo "=================================================="
  printf "🔑 Enter your License Key or Fleet Enrollment Token (or press Enter for Standalone Local Scan): "
  read -r USER_INPUT </dev/tty || true
  TOKEN="$(echo "$USER_INPUT" | tr -d '[:space:]')"
fi

echo "=================================================="
echo " 🛡️ QuarkShield.ai Post-Quantum Fleet Setup"
echo "=================================================="

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64) BINARY_NAME="quarkshield-scanner-darwin-arm64";;
      x86_64) BINARY_NAME="quarkshield-scanner-darwin-amd64";;
      *) echo "Unsupported macOS arch: $ARCH"; exit 1;;
    esac
    INSTALL_DIR="/usr/local/bin"
    ;;
  Linux)
    case "$ARCH" in
      x86_64) BINARY_NAME="quarkshield-scanner-linux-amd64";;
      aarch64|arm64) BINARY_NAME="quarkshield-scanner-linux-arm64";;
      *) echo "Unsupported Linux arch: $ARCH"; exit 1;;
    esac
    INSTALL_DIR="/usr/local/bin"
    ;;
  *)
    echo "❌ Unsupported operating system: $OS"
    exit 1
    ;;
esac

echo "✓ Detected OS: $OS ($ARCH)"
echo "✓ Installing scanner to: $INSTALL_DIR/quarkshield-scanner"

mkdir -p "$INSTALL_DIR"
DOWNLOAD_URL="$SERVER_URL/downloads/$BINARY_NAME"
echo "⬇️ Downloading binary from $DOWNLOAD_URL..."

if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$DOWNLOAD_URL" -o "$INSTALL_DIR/quarkshield-scanner" || curl -fsSL "$SERVER_URL/downloads/quarkshield-scanner" -o "$INSTALL_DIR/quarkshield-scanner"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$INSTALL_DIR/quarkshield-scanner" "$DOWNLOAD_URL" || wget -qO "$INSTALL_DIR/quarkshield-scanner" "$SERVER_URL/downloads/quarkshield-scanner"
else
  echo "❌ Neither curl nor wget found."
  exit 1
fi

chmod +x "$INSTALL_DIR/quarkshield-scanner"
echo "✓ Successfully installed scanner binary."

if [ -n "$TOKEN" ]; then
  echo "🚀 Executing initial host cryptographic discovery scan and enrolling into fleet..."
  if "$INSTALL_DIR/quarkshield-scanner" --server "$SERVER_URL" --token "$TOKEN" --register --quick; then
    echo "=================================================="
    echo "🎉 Setup Complete! Device enrolled in QuarkShield PQC Scanner Fleet."
    echo "=================================================="
  else
    echo "=================================================="
    echo "❌ Enrollment FAILED: this device was NOT added to your fleet (see the error above)."
    echo "   The scanner is installed at $INSTALL_DIR/quarkshield-scanner. Check the token, then retry:"
    echo "   sudo $INSTALL_DIR/quarkshield-scanner --server $SERVER_URL --token <YOUR_LICENSE_KEY_OR_TOKEN> --register --quick"
    echo "=================================================="
    exit 1
  fi
else
  echo ""
  echo "⚠️ No License Key or Fleet Enrollment Token provided."
  echo "🚀 Executing local standalone cryptographic audit..."
  # -o keeps the full findings JSON (thousands of lines) off the terminal.
  "$INSTALL_DIR/quarkshield-scanner" --quick -o /dev/null | grep -v 'Report saved to' || true
  echo "=================================================="
  echo "✅ Setup Complete! QuarkShield Scanner installed to: $INSTALL_DIR/quarkshield-scanner"
  echo ""
  echo "💡 To enroll this device in your central dashboard anytime:"
  echo "   sudo $INSTALL_DIR/quarkshield-scanner --server $SERVER_URL --token <YOUR_LICENSE_KEY_OR_TOKEN> --register --quick"
  echo ""
  echo "💡 Or re-run the 1-click installer with your key or token:"
  echo "   curl -fsSL $SERVER_URL/api/scan/agent/install.sh | sudo bash -s -- --token YOUR_LICENSE_KEY"
  echo "=================================================="
fi
`;

  res.setHeader('Content-Type', 'text/x-shellscript');
  res.send(script);
};

export const getPowerShellInstallerScript = async (req: Request, res: Response) => {
  const host = req.get('host') || 'localhost:5050';
  const proto = req.protocol === 'https' || req.get('x-forwarded-proto') === 'https' ? 'https' : 'http';
  const serverUrl = `${proto}://${host}`;
  // SECURITY: interpolated into a PowerShell script — strip to the token charset so no
  // PowerShell metacharacter ($, `, ", $( … ), newline) can survive (RCE prevention).
  const queryToken = (req.query.token as string || req.query.t as string || '')
    .trim().replace(/[^A-Za-z0-9_-]/g, '').slice(0, 128);

  const script = `# QuarkShield.ai Windows PowerShell 1-Click Installer
param(
    [string]$EnrollmentToken = "${queryToken}",
    [string]$ServerUrl = "${serverUrl}"
)

if (-not $EnrollmentToken -and $env:QUARKSHIELD_TOKEN) {
    $EnrollmentToken = $env:QUARKSHIELD_TOKEN
}

$InstallDir = "$env:ProgramFiles\\QuarkShield"
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$BinaryPath = "$InstallDir\\quarkshield-scanner.exe"
$DownloadUrl = "$ServerUrl/downloads/quarkshield-scanner-windows-amd64.exe"

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " 🛡️ QuarkShield.ai Post-Quantum Fleet Setup (Windows)" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "⬇️ Downloading QuarkShield Windows Scanner..." -ForegroundColor Gray

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -Uri $DownloadUrl -OutFile $BinaryPath -UseBasicParsing

Write-Host "✓ Installed scanner to: $BinaryPath" -ForegroundColor Green

if ($EnrollmentToken) {
    Write-Host "🚀 Registering workstation with QuarkShield central fleet..." -ForegroundColor Cyan
    & $BinaryPath --server $ServerUrl --token $EnrollmentToken --register --quick
    Write-Host "==================================================" -ForegroundColor Green
    Write-Host "🎉 Setup Complete! Workstation enrolled in QuarkShield PQC Fleet." -ForegroundColor Green
    Write-Host "==================================================" -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host "⚠️ No enrollment token provided. Executing local standalone scan..." -ForegroundColor Yellow
    & $BinaryPath --quick
    Write-Host "==================================================" -ForegroundColor Green
    Write-Host "✅ Standalone audit complete! To enroll in your dashboard later:" -ForegroundColor Gray
    Write-Host "   & '$BinaryPath' --server $ServerUrl --token <YOUR_TOKEN> --register --quick" -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Green
}
`;

  res.setHeader('Content-Type', 'text/plain');
  res.send(script);
};

// ==========================================
// 5. TELEMETRY INGESTION PIPELINE
// ==========================================

export const ingestTelemetry = async (req: Request, res: Response) => {
  try {
    let token = req.headers['x-connector-token'] as string;
    if (!token && req.headers['authorization']) {
      const authHeader = req.headers['authorization'];
      if (authHeader.startsWith('Bearer ')) {
        token = authHeader.substring(7);
      }
    }
    if (!token && req.body.token) {
      token = req.body.token;
    }
    if (!token && req.body.licenseKey) {
      token = req.body.licenseKey;
    }
    if (!token && req.body.license_key) {
      token = req.body.license_key;
    }

    if (!token) {
      return res.status(401).json({ error: 'Unauthorized: Fleet token or license key is missing.' });
    }

    token = token.trim();

    let tokenRow: any = null;
    const tokenResult = await pool.query('SELECT * FROM fleet_tokens WHERE token = $1', [token]);
    if (tokenResult.rowCount && tokenResult.rowCount > 0) {
      tokenRow = tokenResult.rows[0];
    } else {
      // Also allow directly enrolling via Enterprise / Partner License Key!
      const licResult = await pool.query(
        "SELECT * FROM admin_licenses WHERE UPPER(TRIM(license_key)) = UPPER(TRIM($1)) AND status != 'revoked'",
        [token]
      );
      if (licResult.rowCount && licResult.rowCount > 0) {
        const lic = licResult.rows[0];
        // DEF-22: reject enrollment with an expired license.
        if (lic.expires_at && new Date(lic.expires_at).getTime() < Date.now()) {
          return res.status(403).json({ error: 'License has expired. Renew the license to continue enrolling machines.' });
        }
        const existingTokenRes = await pool.query(
          "SELECT id, name FROM fleet_tokens WHERE LOWER(tenant_name) = LOWER($1) AND status = 'active' ORDER BY created_at ASC LIMIT 1",
          [lic.tenant_name]
        );
        const existingTok = existingTokenRes.rowCount && existingTokenRes.rowCount > 0 ? existingTokenRes.rows[0] : null;

        tokenRow = {
          id: existingTok ? existingTok.id : null,
          name: existingTok ? existingTok.name : `Direct License Enrollment (${lic.tenant_name})`,
          token: lic.license_key,
          tenant_name: lic.tenant_name,
          license_key: lic.license_key,
          status: 'active'
        };
      }
    }

    if (!tokenRow) {
      return res.status(401).json({ error: 'Unauthorized: Invalid fleet enrollment token or license key.' });
    }

    const { hostname, computer_name, hardware_uuid, os, arch, ip, agent_version, assets } = req.body;
    if (!hostname) {
      return res.status(400).json({ error: 'Malformed payload: expected hostname.' });
    }
    const safeAssets = Array.isArray(assets) ? assets : [];
    const MAX_ASSETS_PER_SYNC = 20000;
    if (safeAssets.length > MAX_ASSETS_PER_SYNC) {
      return res.status(413).json({ error: `Too many assets in one sync (${safeAssets.length} > ${MAX_ASSETS_PER_SYNC}).` });
    }

    // Tenant canonicalization (BILL-1): the fleet TOKEN is the sole authority on which
    // tenant a device belongs to. We must NEVER trust req.body.tenant_name — a client
    // could send a variant spelling ("Acme" vs "acme corp") and land the same physical
    // device under a second tenant string, which the seat counter would see as a second
    // seat. A token that carries no tenant is refused: its NAME is a label, not a tenant,
    // and filing its devices under that name would put them in the inventory of whichever
    // tenant is (or is later) called the same.
    const assignedTenant = (tokenRow.tenant_name || '').trim();
    if (!assignedTenant) {
      return res.status(403).json({ error: 'This enrollment token is not attached to a tenant. Ask your administrator to issue a new token.' });
    }
    const assignedLicense = tokenRow.license_key || req.body.license_key || 'QS-STANDARD-ACTIVE';

    const cleanHwUUID = (hardware_uuid || '').trim();
    const cleanHost = (hostname || '').trim();
    const cleanComp = (computer_name || cleanHost).trim();

    // Deduplication Lookup (BILL-1 / DEF-35): device_id-first.
    // The agent's hardware_uuid is a STABLE device id — a real platform UUID
    // (IOPlatformUUID / Windows MachineGuid / /etc/machine-id) or, when none can be
    // read, a random id persisted to ~/.quarkshield/device_id. When it is present it is
    // AUTHORITATIVE and we match ONLY on it. We deliberately do NOT also match on
    // hostname, because that would (a) MERGE two different machines that happen to share
    // a hostname (e.g. two "DESKTOP-..." or "MacBook-Pro.local" hosts) into one seat, and
    // (b) SPLIT a single machine into two seats when it is renamed. Hostname matching is
    // a fallback ONLY for legacy/misconfigured agents that report no hardware_uuid.
    const tenantMatch = `(LOWER(tenant_name) = LOWER($1) OR LOWER(REPLACE(tenant_name, ' ', '')) = LOWER(REPLACE($1, ' ', '')))`;
    let existingResult = await pool.query(
      cleanHwUUID
        ? `SELECT id, hostname, computer_name, hardware_uuid FROM fleet_machines
             WHERE ${tenantMatch} AND hardware_uuid = $2
             ORDER BY last_seen DESC LIMIT 1;`
        : `SELECT id, hostname, computer_name, hardware_uuid FROM fleet_machines
             WHERE ${tenantMatch}
               AND (hardware_uuid IS NULL OR hardware_uuid = '')
               AND (LOWER(hostname) = LOWER($2) OR LOWER(REPLACE(hostname, '.local', '')) = LOWER(REPLACE($2, '.local', '')))
             ORDER BY last_seen DESC LIMIT 1;`,
      [assignedTenant, cleanHwUUID || cleanHost]
    );

    // Migration adoption: a machine that first enrolled by hostname (no hardware_uuid)
    // and now reports one should ADOPT its existing row instead of creating a duplicate
    // seat. Only matches rows whose hardware_uuid is still blank, so it can never steal
    // another already-identified device. The upsert below backfills the hardware_uuid.
    if (cleanHwUUID && !existingResult.rowCount) {
      existingResult = await pool.query(
        `SELECT id, hostname, computer_name, hardware_uuid FROM fleet_machines
           WHERE ${tenantMatch}
             AND (hardware_uuid IS NULL OR hardware_uuid = '')
             AND (LOWER(hostname) = LOWER($2) OR LOWER(REPLACE(hostname, '.local', '')) = LOWER(REPLACE($2, '.local', '')))
           ORDER BY last_seen DESC LIMIT 1;`,
        [assignedTenant, cleanHost]
      );
    }

    const isExistingMachine = !!(existingResult.rowCount && existingResult.rows[0]?.id);

    // DEF-21: enforce seat limits when enrolling a NEW machine. The seat count is
    // the max of active license seats for the tenant and the client's mca_limit.
    if (!isExistingMachine) {
      const seatRes = await pool.query(
        `SELECT
           COALESCE((SELECT MAX(seats) FROM admin_licenses WHERE LOWER(tenant_name) = LOWER($1) AND status != 'revoked'), 0) AS lic_seats,
           COALESCE((SELECT mca_limit FROM admin_clients WHERE LOWER(name) = LOWER($1) OR LOWER(REPLACE(name,'-','')) = LOWER(REPLACE($1,'-','')) LIMIT 1), 0) AS mca_limit`,
        [assignedTenant]
      );
      const licSeats = Number(seatRes.rows[0]?.lic_seats || 0);
      const mcaLimit = Number(seatRes.rows[0]?.mca_limit || 0);
      const seatLimit = Math.max(licSeats, mcaLimit);
      if (seatLimit > 0) {
        const countRes = await pool.query(
          `SELECT COUNT(*)::int AS n FROM fleet_machines WHERE LOWER(tenant_name) = LOWER($1)`,
          [assignedTenant]
        );
        const current = Number(countRes.rows[0]?.n || 0);
        if (current >= seatLimit) {
          return res.status(403).json({ error: `Seat limit reached (${current}/${seatLimit}). Remove a machine or upgrade the license to enroll more.` });
        }
      }
    }

    let machineId: string;
    if (isExistingMachine) {
      machineId = existingResult.rows[0].id;
    } else {
      const hashInput = cleanHwUUID ? `${assignedTenant}-${cleanHwUUID}` : `${assignedTenant}-${cleanHost}`;
      machineId = 'mach-' + crypto.createHash('sha256').update(hashInput).digest('hex').substring(0, 20);
      // The id is derived from tenant+device with a '-' separator, so two different
      // (tenant, device) pairs can collide. Never let a new enrollment take over a row
      // that belongs to another tenant (the upsert below would otherwise re-home it and
      // the asset purge would wipe the victim's inventory).
      const owner = await pool.query('SELECT tenant_name FROM fleet_machines WHERE id = $1', [machineId]);
      if (owner.rowCount && String(owner.rows[0].tenant_name || '').toLowerCase() !== assignedTenant.toLowerCase()) {
        machineId = 'mach-' + crypto.createHash('sha256').update(`${assignedTenant}\u0000${cleanHwUUID || cleanHost}\u0000v2`).digest('hex').substring(0, 20);
      }
    }
    
    // A probe-only upload adds to what is known about the host; anything else replaces it.
    const probeOnly = isProbeOnlyUpload(safeAssets);
    const processedAssets: any[] = [];
    // CMVP/FIPS Stage 4: modules the agent observed on the host (absent from agents before 2.3.2).
    const hostModuleReport = sanitizeHostModuleReport(req.body?.crypto_modules);
    // The host's system module, only when it passed the identity and FIPS-mode gate. Key and
    // certificate files the agent left unlinked are tied to it as a stated assumption.
    const systemModuleDetail = systemModuleDetailFor(hostModuleReport);

    for (let idx = 0; idx < safeAssets.length; idx++) {
      const rawAsset = safeAssets[idx];
      const uniqueString = `${machineId}-${rawAsset.type}-${rawAsset.name}-${rawAsset.path || ''}-${rawAsset.description}-${idx}`;
      const id = 'asset-' + crypto.createHash('sha256').update(uniqueString).digest('hex').substring(0, 24);

      let isVulnerable = false;
      let riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'secure' = 'low';
      let status = 'Quantum Mapped';
      let recommendation = '';
      let explainer = '';
      let complianceViolations: string[] = [];

      const algo = (rawAsset.algorithm || '').toUpperCase();
      // Only default a key size for asymmetric families where a modulus/curve
      // size is meaningful. NEVER stamp 2048 onto symmetric ciphers, hashes,
      // protocols or configs — that produced bogus "Triple DES 2048-bit" and
      // "ECDSA-2048" labels. Unknown/symmetric → null (UI shows N/A).
      let size: number | null = rawAsset.key_size || rawAsset.keySize || null;
      if (size == null) {
        if (/RSA|DSA|DIFFIE|\bDH\b/.test(algo)) size = 2048;        // asymmetric modulus default
        else if (/ECDSA|ECDH|\bECC\b|\bEC\b|CURVE|ED25519|X25519/.test(algo)) size = 256; // ECC curve default
        // else leave null (symmetric / hash / protocol / config / unknown)
      }

      if (rawAsset.type === 'ssh_key') {
        if (algo.includes('RSA')) {
          isVulnerable = true;
          riskLevel = (size ?? 2048) < 2048 ? 'critical' : 'high';
          status = 'Quantum Vulnerable';
          recommendation = 'Upgrade OpenSSH to 9.8+ and adopt hybrid mlkem768x25519-sha256 or ML-DSA.';
          explainer = "RSA integer factorization is solved in polynomial time by Shor's algorithm.";
          // SSH keys are authentication (signature) keys → FIPS 204 (ML-DSA). SP 800-208 is the
          // LMS/XMSS hash-based-signature standard and does not apply. Sub-2048 RSA also fails SP 800-131A.
          complianceViolations = ['CNSA 2.0', 'NIST FIPS 204 (ML-DSA)', 'EO 14028', ...((size ?? 2048) < 2048 ? ['NIST SP 800-131A'] : [])];
        } else if (algo.includes('DSA')) {
          isVulnerable = true;
          riskLevel = 'critical';
          status = 'Quantum Vulnerable';
          recommendation = 'Delete legacy DSA key immediately. Replace with ML-DSA.';
          explainer = 'DSA is classically and quantum insecure.';
          complianceViolations = ['NIST SP 800-131A', 'CNSA 2.0'];
        } else if (algo.includes('ECDSA') || algo.includes('ED25519')) {
          isVulnerable = true;
          riskLevel = 'high';
          status = 'Quantum Vulnerable';
          recommendation = 'Configure hybrid post-quantum key exchange in ~/.ssh/config.';
          explainer = "Shor's algorithm breaks elliptic curve discrete logarithms.";
          complianceViolations = ['CNSA 2.0', 'NIST FIPS 204 (ML-DSA)'];
        } else if (algo.includes('ML-KEM') || algo.includes('ML-DSA') || algo.includes('SNTRUP761')) {
          isVulnerable = false;
          riskLevel = 'secure';
          status = 'Post-Quantum Secure';
          recommendation = 'Maintain deployment. Fully compliant with NIST PQC standards.';
          explainer = 'Lattice-based cryptography is resilient against classical and quantum cryptanalysis.';
        }
      } else if (rawAsset.type === 'certificate' || rawAsset.type === 'private_key') {
        if (algo.includes('RSA')) {
          isVulnerable = true;
          riskLevel = (size ?? 2048) < 2048 ? 'critical' : 'high';
          status = 'Quantum Vulnerable';
          recommendation = 'Deploy Composite X.509 certificates pairing classical signatures with ML-DSA.';
          explainer = "Shor's algorithm breaks RSA key pairs of any length.";
          complianceViolations = ['CNSA 2.0', 'EO 14028'];
        } else if (algo.includes('ECDSA') || algo.includes('EC')) {
          isVulnerable = true;
          riskLevel = 'high';
          status = 'Quantum Vulnerable';
          recommendation = 'Transition to ML-DSA (FIPS 204) state-certified certificate authorities.';
          explainer = "Elliptic curve discrete logs are cracked in polynomial time by Shor's algorithm.";
          complianceViolations = ['CNSA 2.0'];
        } else if (algo.includes('ML-DSA') || algo.includes('FALCON') || algo.includes('SLH-DSA')) {
          isVulnerable = false;
          riskLevel = 'secure';
          status = 'Post-Quantum Secure';
          recommendation = 'Compliant X.509 PQC certificate.';
          explainer = 'Quantum-resistant digital signature.';
        }
      } else if (rawAsset.type === 'config') {
        // Respect the agent's own finding instead of forcing every config vulnerable
        // (a config that already mandates PQC/AES-256 must not be flagged).
        isVulnerable = rawAsset.isVulnerable !== false;
        riskLevel = (rawAsset.riskLevel as any) || (isVulnerable ? 'high' : 'secure');
        status = isVulnerable ? (rawAsset.status || 'Policy Violation') : 'Compliant';
        recommendation = rawAsset.recommendation || (isVulnerable ? 'Modernize host cryptographic configuration.' : 'Configuration meets current cryptographic policy.');
        explainer = rawAsset.explainer || 'Host cryptographic configuration setting.';
        complianceViolations = isVulnerable ? ['NIST SP 800-52r2', 'CNSA 2.0'] : [];
      } else {
        isVulnerable = rawAsset.isVulnerable || false;
        riskLevel = (rawAsset.riskLevel || 'medium') as any;
        status = isVulnerable ? 'Quantum Vulnerable' : 'Post-Quantum Secure';
        recommendation = rawAsset.recommendation || 'Review asset for cryptographic agility.';
        explainer = rawAsset.explainer || 'Cryptographic asset detected in host storage.';
      }

      processedAssets.push({
        id,
        type: rawAsset.type,
        name: rawAsset.name,
        // Store a canonical algorithm label (strip the agent's prose wrappers such
        // as "Classical TLS / KEX Protocol" / "Legacy Protocol (SSL 2.0)"). Classification
        // above used the RAW value, so vuln/risk is unchanged — this only cleans storage/display.
        algorithm: canonicalizeAlgorithmLabel(rawAsset.algorithm),
        key_size: size,
        hash_algorithm: rawAsset.hash_algorithm || null,
        is_vulnerable: isVulnerable,
        risk_level: riskLevel,
        status,
        description: rawAsset.description,
        recommendation,
        explainer,
        compliance_violations: complianceViolations,
        machine_id: machineId,
        path: rawAsset.path || '',
        // Stage 4: the host module this finding is tied to, only when the agent's own
        // module report contains the reference it names.
        ...(() => {
          const observed = moduleDetailFor(hostModuleReport, rawAsset.cryptoModule);
          if (observed) return { module_detail: observed, module_evidence: typeof rawAsset.cryptoModuleEvidence === 'string' ? rawAsset.cryptoModuleEvidence.slice(0, 600) : null };
          if (systemModuleDetail && isSystemAttributable(rawAsset.type, rawAsset.path)) return { module_detail: systemModuleDetail, module_evidence: SYSTEM_ATTRIBUTION_EVIDENCE };
          return { module_detail: null, module_evidence: null };
        })()
      });
    }

    // Reconciliation counters (DEF-48): the console shows the de-noised inventory, but
    // the agent shows every raw artifact. Capture the pre-collapse total and how many
    // public-CA trust-store certs we fold away, so the UI can bridge the two numbers
    // ("2,896 assets · 2,353 public CA certs de-duplicated") instead of looking lossy.
    const rawAssetCount = processedAssets.length;
    let dedupedCertCount = 0;

    // ---- Scanner-accuracy: collapse the OS / public CA trust-store explosion ----
    // The agent enumerates every certificate inside the OS CA trust bundles
    // (ca-bundle.crt, ca-certificates.crt, *-ca-bundle.pem ...) and every individual
    // public root ("Linux Trust Store: <CA>"), producing hundreds of indistinguishable
    // rows per host. These are PUBLIC trust anchors, not the tenant's own keys, so they
    // inflated asset counts ~9x and skewed posture. Collapse each trust SOURCE to a single
    // informational trust-anchor asset (with the cert count), keeping it visible without
    // the noise. (Scanner follow-up: stop emitting the explosion at source.)
    {
      const COLLAPSE_MIN = 5; // only collapse real explosions, never a one-off private CA
      const bundleKey = (a: any): string | null => {
        if (!/cert/i.test(String(a.type || ''))) return null;
        const n = String(a.name || ''); const p = String(a.path || '');
        if (/(ca-bundle|ca-certificates|tls-ca-bundle|objsign-ca-bundle|email-ca-bundle|-ca-bundle\.pem|\bcacert)/i.test(`${n} ${p}`)) {
          return `file:${(p || n).toLowerCase()}`;                 // collapse per bundle FILE
        }
        if (/^Linux Trust Store:/i.test(n) || /(\/etc\/ssl\/certs|\/etc\/pki\/|\/usr\/share\/ca-certificates)/i.test(p)) {
          return 'os-public-trust-roots';                         // collapse all individual public roots
        }
        return null;
      };
      const groups = new Map<string, any[]>();
      const kept: any[] = [];
      for (const a of processedAssets) {
        const k = bundleKey(a);
        if (k) { (groups.get(k) || groups.set(k, []).get(k)!).push(a); }
        else kept.push(a);
      }
      for (const [k, members] of groups) {
        if (members.length < COLLAPSE_MIN) { kept.push(...members); continue; }
        dedupedCertCount += members.length;
        const rep = members[0];
        const algos = Array.from(new Set(members.map(m => m.algorithm).filter(Boolean)));
        const algoList = algos.join(' / ') || 'RSA/ECC';
        const isFile = k.startsWith('file:');
        kept.push({
          ...rep,
          name: isFile ? rep.name : 'OS Public CA Trust Store (roots)',
          algorithm: algoList,
          is_vulnerable: false,
          risk_level: 'informational',
          status: 'Trust Anchor (OS / public CA store)',
          description: `${isFile ? `OS CA trust bundle "${rep.name}"` : 'System public CA trust store'} — ${members.length} public CA certificate${members.length === 1 ? '' : 's'} (trust anchors, not tenant-owned keys). Algorithms: ${algoList}.`,
          recommendation: 'Public trust anchors are managed via OS / trust-store updates, not PQC key migration.',
        });
      }
      processedAssets.length = 0;
      processedAssets.push(...kept);
    }

    let machine = tallyMachineRisk(processedAssets);

    // A probe-only upload ($18) leaves the stored totals and address alone here; the totals are
    // worked out from the merged findings below.
    const upsertMachineQuery = `
      INSERT INTO fleet_machines (
        id, token_id, hostname, computer_name, hardware_uuid, os, arch, ip, agent_version, status,
        risk_level, quantum_risk_score, asset_count, vulnerable_count, last_seen, last_sync,
        tenant_name, license_key, raw_asset_count, deduped_cert_count
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'online', $10, $11, $12, $13, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, $14, $15, $16, $17)
      ON CONFLICT (id) DO UPDATE SET
        token_id = EXCLUDED.token_id,
        hostname = EXCLUDED.hostname,
        computer_name = COALESCE(NULLIF(EXCLUDED.computer_name, ''), fleet_machines.computer_name),
        hardware_uuid = COALESCE(NULLIF(EXCLUDED.hardware_uuid, ''), fleet_machines.hardware_uuid),
        os = EXCLUDED.os,
        arch = EXCLUDED.arch,
        ip = CASE WHEN $18 THEN fleet_machines.ip ELSE EXCLUDED.ip END,
        agent_version = EXCLUDED.agent_version,
        status = 'online',
        risk_level = CASE WHEN $18 THEN fleet_machines.risk_level ELSE EXCLUDED.risk_level END,
        quantum_risk_score = CASE WHEN $18 THEN fleet_machines.quantum_risk_score ELSE EXCLUDED.quantum_risk_score END,
        asset_count = CASE WHEN $18 THEN fleet_machines.asset_count ELSE EXCLUDED.asset_count END,
        vulnerable_count = CASE WHEN $18 THEN fleet_machines.vulnerable_count ELSE EXCLUDED.vulnerable_count END,
        raw_asset_count = CASE WHEN $18 THEN fleet_machines.raw_asset_count ELSE EXCLUDED.raw_asset_count END,
        deduped_cert_count = CASE WHEN $18 THEN fleet_machines.deduped_cert_count ELSE EXCLUDED.deduped_cert_count END,
        last_seen = CURRENT_TIMESTAMP,
        last_sync = CURRENT_TIMESTAMP,
        tenant_name = COALESCE(NULLIF(EXCLUDED.tenant_name, ''), fleet_machines.tenant_name, $14),
        license_key = COALESCE(NULLIF(EXCLUDED.license_key, ''), fleet_machines.license_key, $15)
      WHERE REPLACE(LOWER(COALESCE(fleet_machines.tenant_name, '')), ' ', '') IN ('', REPLACE(LOWER(EXCLUDED.tenant_name), ' ', ''));
    `;
    await pool.query(upsertMachineQuery, [
      machineId,
      tokenRow.id,
      hostname,
      cleanComp,
      cleanHwUUID,
      os || 'unknown',
      arch || 'x86_64',
      ip || req.ip || '127.0.0.1',
      agent_version || '2.1.0',
      machine.riskLevel,
      machine.riskScore,
      machine.total,
      machine.vulnerable,
      assignedTenant,
      assignedLicense,
      rawAssetCount,
      dedupedCertCount,
      probeOnly
    ]);

    if (tokenRow.id) {
      await pool.query('UPDATE fleet_tokens SET status = $1, last_sync = CURRENT_TIMESTAMP WHERE id = $2', ['active', tokenRow.id]);
    }

    // Stage 4: keep the host's module report from this scan. Scoped to the token the upsert just wrote, so a
    // report the upsert's tenant guard refused cannot land on another tenant's machine row.
    // An agent that sends no report (older than 2.3.2) clears it: a stale list must not outlive
    // the scan it came from.
    // A probe is not a scan, so one without a report clears nothing.
    if (hostModuleReport || !probeOnly) await pool.query('UPDATE fleet_machines SET crypto_modules = $1 WHERE id = $2 AND token_id IS NOT DISTINCT FROM $3',
      [hostModuleReport ? JSON.stringify(hostModuleReport) : null, machineId, tokenRow.id]);

    // BILL-7: record + geolocate the machine's PUBLIC egress IP (from Cloudflare
    // headers on this report). Fire-and-forget; the stored `ip` above stays the
    // agent's local interface address.
    geoLocateMachine(req, machineId);

    // Capture the previous asset fingerprints BEFORE replacing them, so we can
    // record what changed since the last scan (DEF-36 drift detection).
    const prevAssetsRes = await pool.query(
      "SELECT type, name, algorithm, COALESCE(path,'') AS path, is_vulnerable FROM assets WHERE machine_id = $1",
      [machineId]
    );
    const fp = (name: string, algo: string, path: string) => `${name}|${algo}|${path}`;
    const prevMap = new Map<string, boolean>();
    // Only findings this upload replaces can show up as removed.
    const isReplaced = probeOnly ? supersededBy(processedAssets) : () => true;
    for (const r of prevAssetsRes.rows) if (isReplaced(r)) prevMap.set(fp(r.name, r.algorithm, r.path || ''), r.is_vulnerable);
    const hadBaseline = prevAssetsRes.rows.length > 0; // don't emit "added" drift for the first-ever scan

    // Purge previous scan findings for this machine to keep ONLY the latest sync data
    // (for a probe-only upload, just the earlier readings of the same endpoints).
    // Done in ONE transaction with the inserts so a concurrent sync (agent retry +
    // scheduled pull) cannot interleave and leave a half inventory.
    const txn = await pool.connect();
    try {
    await txn.query('BEGIN');
    await txn.query('SELECT 1 FROM fleet_machines WHERE id = $1 FOR UPDATE', [machineId]);
    if (probeOnly) {
      const stored = await txn.query('SELECT id, type, path FROM assets WHERE machine_id = $1', [machineId]);
      await txn.query('DELETE FROM assets WHERE id = ANY($1)', [stored.rows.filter(isReplaced).map(r => r.id)]);
    } else {
      await txn.query('DELETE FROM assets WHERE machine_id = $1', [machineId]);
    }

    const assetQuery = `
      INSERT INTO assets (
        id, type, name, algorithm, key_size, hash_algorithm, 
        is_vulnerable, risk_level, status, description, 
        recommendation, explainer, compliance_violations, machine_id, path,
        tenant_name, source, source_ref, purpose,
        crypto_module, crypto_module_evidence, crypto_module_detail
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
      ON CONFLICT (id) DO UPDATE SET
        name = EXCLUDED.name,
        algorithm = EXCLUDED.algorithm,
        key_size = EXCLUDED.key_size,
        hash_algorithm = EXCLUDED.hash_algorithm,
        is_vulnerable = EXCLUDED.is_vulnerable,
        risk_level = EXCLUDED.risk_level,
        status = EXCLUDED.status,
        description = EXCLUDED.description,
        recommendation = EXCLUDED.recommendation,
        explainer = EXCLUDED.explainer,
        compliance_violations = EXCLUDED.compliance_violations,
        machine_id = EXCLUDED.machine_id,
        path = EXCLUDED.path,
        tenant_name = EXCLUDED.tenant_name,
        source = EXCLUDED.source,
        source_ref = EXCLUDED.source_ref,
        purpose = EXCLUDED.purpose,
        crypto_module = EXCLUDED.crypto_module,
        crypto_module_evidence = EXCLUDED.crypto_module_evidence,
        crypto_module_detail = EXCLUDED.crypto_module_detail;
    `;

    for (const a of processedAssets) {
      // Persist the crypto PURPOSE (single source of truth: cryptoPurpose.ts) so the
      // CBOM inventory is queryable by what the key/cert is FOR, not just its algorithm.
      const purpose = classifyPurpose({
        type: a.type, name: a.name, algorithm: a.algorithm,
        key_size: a.key_size, hash_algorithm: a.hash_algorithm,
        description: a.description, explainer: a.explainer,
      });
      await txn.query(assetQuery, [
        a.id, a.type, a.name, a.algorithm, a.key_size, a.hash_algorithm,
        a.is_vulnerable, a.risk_level, a.status, a.description,
        a.recommendation, a.explainer, a.compliance_violations, a.machine_id,
        a.path, assignedTenant, 'endpoint_deploy', cleanHost, purpose,
        a.module_detail ? a.module_detail.key : null,
        a.module_detail ? a.module_evidence : null,
        a.module_detail ? JSON.stringify(a.module_detail) : null
      ]);
    }
    if (probeOnly) {
      machine = tallyMachineRisk(
        (await txn.query('SELECT is_vulnerable, risk_level FROM assets WHERE machine_id = $1', [machineId])).rows);
      // raw_asset_count moves with the total, keeping the number folded by the last scan.
      await txn.query(
        `UPDATE fleet_machines SET risk_level = $2, quantum_risk_score = $3, vulnerable_count = $4,
                raw_asset_count = raw_asset_count + $5 - asset_count, asset_count = $5
          WHERE id = $1`,
        [machineId, machine.riskLevel, machine.riskScore, machine.vulnerable, machine.total]);
    }
    await txn.query('COMMIT');
    } catch (txErr) {
      await txn.query('ROLLBACK').catch(() => {});
      throw txErr;
    } finally {
      txn.release();
    }

    // Certificate inventory. Reads the raw upload: the trust-store folding above also
    // hides web server certificates kept under /etc/ssl/certs or /etc/pki.
    await ingestAgentCertificates(req.body, { tenant: assignedTenant, machineId, hostname: cleanHost });

    // Ingest Software BOM components into tenant's sbom_components catalog
    const sbomUpsertQuery = `
      INSERT INTO sbom_components (
        id, tenant_name, source, source_ref, file_path, name, version, ecosystem, purl, license,
        has_vulnerabilities, vuln_count, max_severity, vulnerabilities, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, CURRENT_TIMESTAMP)
      ON CONFLICT (id) DO UPDATE SET
        source_ref = EXCLUDED.source_ref,
        file_path = EXCLUDED.file_path,
        name = EXCLUDED.name,
        version = EXCLUDED.version,
        ecosystem = EXCLUDED.ecosystem,
        purl = EXCLUDED.purl,
        license = EXCLUDED.license,
        has_vulnerabilities = EXCLUDED.has_vulnerabilities,
        vuln_count = EXCLUDED.vuln_count,
        max_severity = EXCLUDED.max_severity,
        vulnerabilities = EXCLUDED.vulnerabilities,
        updated_at = CURRENT_TIMESTAMP;
    `;

    for (const a of processedAssets) {
      if (a.type === 'package' || a.type === 'sbom' || a.type === 'library' || a.type === 'dependency') {
        const rawItem = safeAssets.find((sa: any) => sa.name === a.name || sa.path === a.path) || {};
        const ecosystem = rawItem.ecosystem || (a.path?.includes('package.json') ? 'npm' : (a.path?.includes('requirements.txt') ? 'pypi' : (a.path?.includes('go.mod') ? 'golang' : 'os_pkg')));
        const version = rawItem.version || 'installed';
        const purl = `pkg:${ecosystem}/${encodeURIComponent(a.name)}@${encodeURIComponent(version)}`;
        
        let vulnerabilities: any[] = [];
        if (Array.isArray(rawItem.cveList) && rawItem.cveList.length > 0) {
          vulnerabilities = rawItem.cveList.map((cve: string) => ({
            cveId: cve,
            title: `${a.name} ${cve} Security Vulnerability`,
            cvssScore: a.risk_level === 'critical' ? 9.8 : (a.risk_level === 'high' ? 8.2 : 5.5),
            severity: a.risk_level === 'critical' ? 'critical' : (a.risk_level === 'high' ? 'high' : 'medium'),
            fixedVersion: 'latest',
            remediationCmd: a.recommendation || '',
            description: a.explainer || a.description || ''
          }));
        } else if (a.is_vulnerable) {
          const cveMatch = (a.status + ' ' + a.description).match(/CVE-[0-9]{4}-[0-9]+/i);
          const cveId = cveMatch ? cveMatch[0].toUpperCase() : 'CVE-PQC-EXPOSURE';
          vulnerabilities = [{
            cveId,
            title: `${a.name} Classical Cryptography / Vulnerability`,
            cvssScore: a.risk_level === 'critical' ? 9.8 : (a.risk_level === 'high' ? 8.0 : 6.0),
            severity: a.risk_level === 'critical' ? 'critical' : (a.risk_level === 'high' ? 'high' : 'medium'),
            fixedVersion: 'latest',
            remediationCmd: a.recommendation || '',
            description: a.explainer || a.description || ''
          }];
        }

        const sbomId = 'sbom-' + crypto.createHash('sha256').update(`${assignedTenant}-${cleanHost}-${a.name}-${version}`).digest('hex').substring(0, 24);

        await pool.query(sbomUpsertQuery, [
          sbomId,
          assignedTenant,
          'endpoint',
          cleanHost,
          a.path || a.name,
          a.name,
          version,
          ecosystem,
          purl,
          rawItem.license || 'Open Source',
          a.is_vulnerable,
          vulnerabilities.length,
          a.risk_level,
          JSON.stringify(vulnerabilities)
        ]).catch(err => console.warn('Failed to upsert sbom_component from telemetry:', err.message));
      }
    }

    // Record drift: assets added/removed since the previous scan (DEF-36).
    try {
      const newMap = new Map<string, boolean>();
      for (const a of processedAssets) newMap.set(fp(a.name, a.algorithm, a.path || ''), a.is_vulnerable);
      const driftRows: any[] = [];
      const newVulnerable: Array<{ name: string; algorithm: string }> = [];
      if (hadBaseline) {
        for (const [k, vuln] of newMap) if (!prevMap.has(k)) {
          driftRows.push(['added', k, vuln]);
          if (vuln) { const [n, a] = String(k).split('|'); newVulnerable.push({ name: n, algorithm: a }); }
        }
        for (const [k, vuln] of prevMap) if (!newMap.has(k)) driftRows.push(['removed', k, vuln]);
      }
      for (const [changeType, key, vuln] of driftRows) {
        const [aname, algo] = String(key).split('|');
        await pool.query(
          `INSERT INTO fleet_drift_events (id, machine_id, tenant_name, change_type, asset_name, algorithm, is_vulnerable)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          ['drift-' + crypto.randomUUID().substring(0, 12), machineId, assignedTenant, changeType, aname, algo, vuln]
        );
      }
      // DEF-54: notify (email + webhook) on new vulnerable assets or a high score.
      maybeSendAlert({
        tenant: assignedTenant,
        machineId,
        hostname: cleanHost,
        riskScore: machine.riskScore,
        newVulnerable,
      }).catch(() => {});
    } catch (driftErr) {
      console.warn('Drift recording failed:', driftErr);
    }

    // Upsert today's Daily Historical Snapshot for this tenant
    try {
      const snapAgg = await pool.query(`
        SELECT 
          COUNT(DISTINCT m.id) as active_workstations,
          COALESCE(SUM(m.asset_count), 0) as total_assets,
          COALESCE(SUM(m.vulnerable_count), 0) as vulnerable_assets,
          COALESCE(ROUND(AVG(m.quantum_risk_score)), 0) as average_risk_score
        FROM fleet_machines m
        WHERE LOWER(m.tenant_name) = LOWER($1)
      `, [assignedTenant]);

      const snapRow = snapAgg.rows[0];
      const todayDate = new Date().toISOString().substring(0, 10);
      const snapId = 'snap-' + crypto.createHash('sha256').update(assignedTenant + '-' + todayDate).digest('hex').substring(0, 16);

      await pool.query(`
        INSERT INTO fleet_daily_snapshots (
          id, tenant_name, snapshot_date, active_workstations, total_assets, vulnerable_assets,
          average_risk_score
        ) VALUES ($1, $2, CURRENT_DATE, $3, $4, $5, $6)
        ON CONFLICT (tenant_name, snapshot_date) DO UPDATE SET
          active_workstations = EXCLUDED.active_workstations,
          total_assets = EXCLUDED.total_assets,
          vulnerable_assets = EXCLUDED.vulnerable_assets,
          average_risk_score = EXCLUDED.average_risk_score,
          created_at = CURRENT_TIMESTAMP;
      `, [
        snapId,
        assignedTenant,
        parseInt(snapRow?.active_workstations || '1', 10),
        parseInt(snapRow?.total_assets || '0', 10),
        parseInt(snapRow?.vulnerable_assets || '0', 10),
        parseInt(snapRow?.average_risk_score || '0', 10)
      ]);
    } catch (snapErr) {
      console.warn('Could not record daily snapshot:', snapErr);
    }

    // DEF-55: this telemetry push satisfies any outstanding on-demand pull for this
    // machine. Flip its dispatched scan_and_sync commands to 'completed' so the queue
    // reflects reality (instead of an unbounded 'dispatched' backlog) and the console can
    // report the pull as done. Only 'dispatched' (already delivered to the agent) is
    // completed — a still-'pending' command the agent hasn't fetched yet is left alone.
    try {
      await pool.query(
        "UPDATE fleet_commands SET status = 'completed', completed_at = NOW() WHERE machine_id = $1 AND command = 'scan_and_sync' AND status = 'dispatched'",
        [machineId]
      );
    } catch (cmdErr) {
      console.warn('Could not close out pull commands:', cmdErr);
    }

    // Push-upgrade: telemetry from an agent now running the version an upgrade
    // command asked for (or newer) proves that upgrade was applied — close it.
    await closeAppliedUpgrades(machineId, agent_version);

    // Tenant resolved from the fleet token, for the Threat & Risk Graph rebuild hook.
    res.locals.tenant = assignedTenant;
    res.status(201).json({
      success: true,
      tokenName: tokenRow.name,
      machineId,
      hostname,
      computerName: cleanComp,
      quantumRiskScore: machine.riskScore,
      riskLevel: machine.riskLevel,
      processedCount: processedAssets.length,
      vulnerableCount: machine.vulnerable
    });

  } catch (err: any) {
    console.error('Error in fleet telemetry ingestion:', err);
    res.status(500).json({ error: 'Failed to process telemetry.' });
  }
};

// Enqueue on-demand pull/sync command for a workstation
export const enqueuePullCommand = async (req: Request, res: Response) => {
  try {
    const { machineId } = req.params;
    const owner = await pool.query(
      `SELECT COALESCE(NULLIF(m.tenant_name, ''), NULLIF(t.tenant_name, ''), t.name) AS tenant
         FROM fleet_machines m LEFT JOIN fleet_tokens t ON m.token_id = t.id
        WHERE m.id = $1`,
      [machineId]
    );
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant)) {
      return res.status(404).json({ error: 'Fleet machine not found.' });
    }
    const commandId = 'cmd-' + crypto.randomBytes(8).toString('hex');
    await pool.query(`
      INSERT INTO fleet_commands (id, machine_id, command, status)
      VALUES ($1, $2, 'scan_and_sync', 'pending')
    `, [commandId, machineId]);

    res.json({ success: true, commandId, machineId, message: 'On-demand sync command queued for workstation.' });
  } catch (err: any) {
    console.error('Error queuing pull command:', err);
    res.status(500).json({ error: 'Failed to queue command.' });
  }
};

// Cryptographic drift history for a tenant (or a single machine) — DEF-36.
export const getFleetDrift = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant) return denyUnscoped(res);
    const machineId = (req.query.machine_id as string) || '';
    const limit = Math.min(Number(req.query.limit) || 100, 500);
    const params: any[] = [];
    let where = '';
    // SECURITY: EXACT tenant match (was `%tenant%` → cross-tenant drift-history leak).
    if (tenant) { params.push(tenant); where += `${params.length === 1 ? ' WHERE' : ' AND'} (LOWER(COALESCE(tenant_name,'')) = LOWER($${params.length}))`; }
    if (machineId) { params.push(machineId); where += `${params.length === 1 ? ' WHERE' : ' AND'} machine_id = $${params.length}`; }
    params.push(limit);
    const result = await pool.query(
      `SELECT id, machine_id as "machineId", tenant_name as "tenantName", change_type as "changeType",
              asset_name as "assetName", algorithm, is_vulnerable as "isVulnerable", detected_at as "detectedAt"
       FROM fleet_drift_events${where} ORDER BY detected_at DESC LIMIT $${params.length}`,
      params
    );
    res.json(result.rows);
  } catch (err: any) {
    console.error('Error fetching drift events:', err);
    res.status(500).json({ error: 'Failed to retrieve drift history.' });
  }
};

// Enqueue a bulk on-demand pull for the whole fleet, or a region/country subset.
// Body: { country?: "US" }  (optional — omit to pull every enrolled endpoint).
// Each agent honors it on its next poll while the QuarkShield app is running.
// Reusable core: enqueue a pending scan_and_sync for every tenant machine matching an
// optional region/country scope, de-duping against existing pending pulls. Returns the
// number of machines matched. Used by the HTTP handler AND the recurring scheduler.
export const enqueuePullsForScope = async (
  tenant: string,
  opts: { group?: string | null }
): Promise<number> => {
  const group = (opts.group || '').toString().trim() || null;

  const params: any[] = [tenant];
  let groupClause = '';
  if (group) {
    params.push(group);
    groupClause = ` AND LOWER(${EFFECTIVE_GROUP}) = LOWER($${params.length})`;
  }
  const machines = await pool.query(
    `SELECT m.id
       FROM fleet_machines m
       LEFT JOIN fleet_tokens t ON m.token_id = t.id
      WHERE (LOWER(m.tenant_name) = LOWER($1)
          OR LOWER(REPLACE(m.tenant_name, ' ', '')) = LOWER(REPLACE($1, ' ', '')))
        ${groupClause}`,
    params
  );
  if (machines.rowCount === 0) return 0;

  const values: string[] = [];
  const vParams: any[] = [];
  let i = 1;
  for (const row of machines.rows) {
    const cid = 'cmd-' + crypto.randomBytes(8).toString('hex');
    values.push(`($${i++}, $${i++}, 'scan_and_sync', 'pending')`);
    vParams.push(cid, row.id);
  }
  await pool.query(
    `INSERT INTO fleet_commands (id, machine_id, command, status)
     SELECT v.id, v.machine_id, v.command, v.status
       FROM (VALUES ${values.join(',')}) AS v(id, machine_id, command, status)
      WHERE NOT EXISTS (
        SELECT 1 FROM fleet_commands fc
         WHERE fc.machine_id = v.machine_id AND fc.command = 'scan_and_sync' AND fc.status = 'pending'
      )`,
    vParams
  );
  return machines.rowCount ?? 0;
};

export const enqueueBulkPullCommand = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved for bulk pull.' });
    }
    const group = (req.body?.group || '').toString().trim() || null;
    const queued = await enqueuePullsForScope(tenant, { group });
    res.json({
      success: true,
      queued,
      group,
      message: queued === 0
        ? 'No matching endpoints to pull.'
        : `On-demand sync queued for ${queued} endpoint(s)${group ? ' in group ' + group : ''}.`
    });
  } catch (err: any) {
    console.error('Error queuing bulk pull command:', err);
    res.status(500).json({ error: 'Failed to queue bulk pull.' });
  }
};

// ==========================================
// PUSH-UPGRADE (remote agent upgrade from the console)
// ==========================================
// An admin asks out-of-date endpoints to upgrade themselves. The server only
// forwards the published release manifest and its signature; every agent verifies
// that signature against the release key it was built with, then the download's
// SHA-256, the OS code signature and a self-test, before swapping. See
// lib/agentRelease.ts and agent/updater.go.

// An upgrade command is finished once its endpoint reports the version it asked
// for (or newer). `details` holds the target version for upgrade commands.
const closeAppliedUpgrades = async (machineId: string, agentVersion: unknown): Promise<void> => {
  try {
    const open = await pool.query(
      "SELECT id, details FROM fleet_commands WHERE machine_id = $1 AND command = 'upgrade' AND status = 'dispatched'",
      [machineId]
    );
    const done = open.rows
      .filter(c => cmpAgentVersion((agentVersion || '').toString(), (c.details || '').toString()) >= 0)
      .map(c => c.id);
    if (done.length > 0) {
      await pool.query("UPDATE fleet_commands SET status = 'completed', completed_at = NOW() WHERE id = ANY($1)", [done]);
    }
  } catch (cmdErr) {
    console.warn('Could not close out upgrade commands:', cmdErr);
  }
};

const recordUpgradeAudit = async (
  actor: string, scope: string, tenant: string, version: string, machineIds: string[], force: boolean, ip?: string
): Promise<void> => {
  try {
    await pool.query(
      `INSERT INTO audit_logs (id, action, actor, details, ip_address)
       VALUES ($1, 'fleet_upgrade_enqueue', $2, $3, $4)`,
      [
        'aud-' + crypto.randomBytes(8).toString('hex'),
        actor || 'unknown',
        JSON.stringify({ scope, tenant, version, force, machineCount: machineIds.length, machineIds: machineIds.slice(0, 200) }),
        ip || null,
      ]
    );
  } catch (e) {
    console.warn('Could not record upgrade audit log:', e);
  }
};

// Queue one upgrade command unless one is already in flight for the machine.
// Returns the command id, or null if skipped as a duplicate.
const enqueueUpgradeForMachine = async (
  machineId: string, release: AgentRelease, force: boolean, issuedBy: string, scope: 'machine' | 'group' | 'all'
): Promise<string | null> => {
  const commandId = 'cmd-' + crypto.randomBytes(8).toString('hex');
  // $2 is cast explicitly: it is used both as an inserted value and in a comparison,
  // and PostgreSQL refuses to guess one type for the two uses.
  const ins = await pool.query(
    `INSERT INTO fleet_commands (id, machine_id, command, status, details, args, issued_by, scope)
     SELECT $1, $2::text, 'upgrade', 'pending', $3, $4::jsonb, $5, $6
      WHERE NOT EXISTS (
        SELECT 1 FROM fleet_commands fc
         WHERE fc.machine_id = $2::text AND fc.command = 'upgrade'
           AND fc.status IN ('pending', 'dispatched')
           AND fc.created_at > NOW() - ($7 || ' minutes')::interval
      )
     RETURNING id`,
    [
      commandId, machineId, release.version,
      JSON.stringify({ manifest: release.manifest, signature: release.signature, force }),
      issuedBy, scope, String(UPGRADE_IN_FLIGHT_MIN),
    ]
  );
  return ins.rowCount && ins.rowCount > 0 ? commandId : null;
};

const UPGRADE_REFUSALS: Record<string, { code: number; error: (latest: string, current: string) => string }> = {
  current: { code: 409, error: (l, c) => `This endpoint is already running the latest agent (${c || l}).` },
  manual: { code: 409, error: (l, c) => `Agent ${c || '(unknown version)'} is too old to upgrade itself. Install ${l} on this endpoint once; later releases can then be pushed from here.` },
  unsupported: { code: 422, error: (l) => `Release ${l} has no build for this endpoint's platform.` },
};

// POST /api/fleet/machines/:machineId/upgrade   { force?: boolean }
export const enqueueUpgradeCommand = async (req: Request, res: Response) => {
  try {
    const { machineId } = req.params;
    const force = req.body?.force === true;
    const m = await pool.query(
      `SELECT m.os, m.arch, m.agent_version AS "agentVersion",
              COALESCE(NULLIF(m.tenant_name, ''), NULLIF(t.tenant_name, ''), t.name) AS tenant
         FROM fleet_machines m LEFT JOIN fleet_tokens t ON m.token_id = t.id
        WHERE m.id = $1`,
      [machineId]
    );
    // 404 (not 403) so another tenant's machine id is never confirmed to exist.
    if (m.rowCount === 0 || !canAccessTenant(req, m.rows[0].tenant)) {
      return res.status(404).json({ error: 'Fleet machine not found.' });
    }
    const release = loadAgentRelease();
    if (!release) {
      return res.status(503).json({ error: 'No signed agent release is published on this server yet.' });
    }
    const row = m.rows[0];
    const state = upgradeStateFor(release, row, force);
    if (state !== 'pushable') {
      const r = UPGRADE_REFUSALS[state];
      return res.status(r.code).json({ error: r.error(release.version, row.agentVersion || ''), upgradeState: state });
    }
    const commandId = await enqueueUpgradeForMachine(machineId, release, force, req.user?.email || '', 'machine');
    if (!commandId) {
      return res.json({ success: true, machineId, alreadyQueued: true, version: release.version, message: 'An upgrade is already in progress for this endpoint.' });
    }
    await recordUpgradeAudit(req.user?.email || '', 'machine', row.tenant, release.version, [machineId], force, req.ip);
    res.json({ success: true, commandId, machineId, version: release.version, message: `Upgrade to ${release.version} queued.` });
  } catch (err: any) {
    console.error('Error queuing upgrade command:', err);
    res.status(500).json({ error: 'Failed to queue upgrade.' });
  }
};

// POST /api/fleet/upgrade-bulk   { group?: string }
// Queues an upgrade for every endpoint in the tenant (optionally one group) that
// is behind the published release and able to upgrade itself.
export const enqueueBulkUpgradeCommand = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved for bulk upgrade.' });
    }
    const release = loadAgentRelease();
    if (!release) {
      return res.status(503).json({ error: 'No signed agent release is published on this server yet.' });
    }
    const group = (req.body?.group || '').toString().trim() || null;
    const params: any[] = [tenant];
    let groupClause = '';
    if (group) { params.push(group); groupClause = ` AND LOWER(${EFFECTIVE_GROUP}) = LOWER($${params.length})`; }
    const machines = await pool.query(
      `SELECT m.id, m.os, m.arch, m.agent_version AS "agentVersion"
         FROM fleet_machines m
         LEFT JOIN fleet_tokens t ON m.token_id = t.id
        WHERE (LOWER(COALESCE(m.tenant_name, '')) = LOWER($1) OR LOWER(COALESCE(t.tenant_name, '')) = LOWER($1))
          ${groupClause}`,
      params
    );

    const scope = group ? 'group' : 'all';
    const queuedIds: string[] = [];
    const skipped = { current: 0, manual: 0, unsupported: 0, alreadyQueued: 0 };
    for (const row of machines.rows) {
      const state = upgradeStateFor(release, row);
      if (state !== 'pushable') {
        if (state === 'current' || state === 'manual' || state === 'unsupported') skipped[state]++;
        continue;
      }
      const id = await enqueueUpgradeForMachine(row.id, release, false, req.user?.email || '', scope);
      if (id) queuedIds.push(row.id); else skipped.alreadyQueued++;
    }
    if (queuedIds.length > 0) {
      await recordUpgradeAudit(req.user?.email || '', scope, tenant, release.version, queuedIds, false, req.ip);
    }
    const notes: string[] = [];
    if (skipped.manual) notes.push(`${skipped.manual} too old to upgrade themselves (install ${release.version} once)`);
    if (skipped.alreadyQueued) notes.push(`${skipped.alreadyQueued} already in progress`);
    if (skipped.unsupported) notes.push(`${skipped.unsupported} with no build for their platform`);
    res.json({
      success: true,
      queued: queuedIds.length,
      skipped,
      version: release.version,
      group,
      message: (queuedIds.length === 0
        ? 'No endpoints were queued for upgrade'
        : `Upgrade to ${release.version} queued for ${queuedIds.length} endpoint(s)${group ? ' in group ' + group : ''}`)
        + (notes.length ? ` — ${notes.join('; ')}.` : '.'),
    });
  } catch (err: any) {
    console.error('Error queuing bulk upgrade command:', err);
    res.status(500).json({ error: 'Failed to queue bulk upgrade.' });
  }
};

// ==========================================
// FLEET PROBE (on-demand TLS endpoint probing for the Threat & Risk Graph)
// ==========================================
// An admin triggers the agent's TLS endpoint prober against a tenant-scoped list
// of host:port targets. The agent runs ProbeEndpoint per target and uploads the
// resulting `network_probe` findings in its next telemetry sync; topology R3/R2
// then draw connects_to / serves arrows. See agent/FLEET-PROBE-PLAN.md.

// Max probe commands a single machine may have queued/dispatched within the window
// (per-machine rate limit — stops a compromised console turning the fleet into a
// distributed scanner by spamming probe commands).
const PROBE_RATE_WINDOW_MIN = 10;
const PROBE_RATE_MAX_PER_WINDOW = 5;

// Tenant kill switch: refuse to enqueue if the tenant has remote probing disabled.
// Absent policy row = enabled (default on). Separate from the per-host agent flag.
const probeEnabledForTenant = async (tenant: string): Promise<boolean> => {
  const r = await pool.query(
    'SELECT probe_enabled FROM tenant_probe_policy WHERE LOWER(tenant_name) = LOWER($1)',
    [tenant]
  );
  if (r.rowCount === 0) return true;
  return r.rows[0].probe_enabled !== false;
};

// Count recent probe commands for a machine (rate-limit gate). Counts pending +
// dispatched within the window; completed older commands don't count against it.
const recentProbeCount = async (machineId: string): Promise<number> => {
  const r = await pool.query(
    `SELECT COUNT(*)::int AS n FROM fleet_commands
      WHERE machine_id = $1 AND command = 'probe'
        AND created_at > NOW() - ($2 || ' minutes')::interval`,
    [machineId, String(PROBE_RATE_WINDOW_MIN)]
  );
  return r.rows[0]?.n ?? 0;
};

const recordProbeAudit = async (
  actor: string,
  scope: string,
  tenant: string,
  targets: string[],
  machineCount: number,
  ip?: string
): Promise<void> => {
  try {
    await pool.query(
      `INSERT INTO audit_logs (id, action, actor, details, ip_address)
       VALUES ($1, 'fleet_probe_enqueue', $2, $3, $4)`,
      [
        'aud-' + crypto.randomBytes(8).toString('hex'),
        actor || 'unknown',
        JSON.stringify({ scope, tenant, machineCount, targetCount: targets.length, targets }),
        ip || null,
      ]
    );
  } catch (e) {
    console.warn('Could not record probe audit log:', e);
  }
};

// Enqueue a single-machine probe command. Validates ownership + rate limit; the
// caller has already validated targets. Returns the new command id.
const enqueueProbeForMachine = async (
  machineId: string,
  targets: string[],
  issuedBy: string,
  scope: 'machine' | 'group' | 'all' = 'machine'
): Promise<string> => {
  const commandId = 'cmd-' + crypto.randomBytes(8).toString('hex');
  await pool.query(
    `INSERT INTO fleet_commands (id, machine_id, command, status, args, issued_by, scope)
     VALUES ($1, $2, 'probe', 'pending', $3::jsonb, $4, $5)`,
    [commandId, machineId, JSON.stringify({ targets }), issuedBy, scope]
  );
  return commandId;
};

// POST /api/fleet/machines/:machineId/probe  { targets: string[] }
export const enqueueProbeCommand = async (req: Request, res: Response) => {
  try {
    const { machineId } = req.params;
    const owner = await pool.query(
      `SELECT COALESCE(NULLIF(m.tenant_name, ''), NULLIF(t.tenant_name, ''), t.name) AS tenant
         FROM fleet_machines m LEFT JOIN fleet_tokens t ON m.token_id = t.id
        WHERE m.id = $1`,
      [machineId]
    );
    // SECURITY: a 404 (not 403) for a machine the caller can't see avoids
    // confirming the existence of another tenant's machine id.
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant)) {
      return res.status(404).json({ error: 'Fleet machine not found.' });
    }
    const tenant = owner.rows[0].tenant;

    if (!(await probeEnabledForTenant(tenant))) {
      return res.status(403).json({ error: 'Remote endpoint probing is disabled for this tenant.' });
    }

    const v = validateProbeTargets(req.body?.targets);
    if (!v.ok) return res.status(400).json({ error: v.error });

    if ((await recentProbeCount(machineId)) >= PROBE_RATE_MAX_PER_WINDOW) {
      return res.status(429).json({
        error: `Probe rate limit reached for this endpoint (max ${PROBE_RATE_MAX_PER_WINDOW} per ${PROBE_RATE_WINDOW_MIN} min). Try again shortly.`,
      });
    }

    const commandId = await enqueueProbeForMachine(machineId, v.targets, req.user?.email || '');
    await recordProbeAudit(req.user?.email || '', 'machine', tenant, v.targets, 1, req.ip);

    res.json({
      success: true,
      commandId,
      machineId,
      targets: v.targets,
      message: `Probe of ${v.targets.length} target(s) queued for this endpoint.`,
    });
  } catch (err: any) {
    console.error('Error queuing probe command:', err);
    res.status(500).json({ error: 'Failed to queue probe command.' });
  }
};

// Reusable core: enqueue a probe for every tenant machine matching an optional
// group scope, honoring the per-machine rate limit (machines over the limit are
// skipped, not failed). Returns the count queued. Targets are pre-validated.
export const enqueueProbesForScope = async (
  tenant: string,
  targets: string[],
  issuedBy: string,
  opts: { group?: string | null }
): Promise<{ queued: number; skipped: number }> => {
  const group = (opts.group || '').toString().trim() || null;
  const params: any[] = [tenant];
  let groupClause = '';
  if (group) {
    params.push(group);
    groupClause = ` AND LOWER(${EFFECTIVE_GROUP}) = LOWER($${params.length})`;
  }
  const machines = await pool.query(
    `SELECT m.id
       FROM fleet_machines m
       LEFT JOIN fleet_tokens t ON m.token_id = t.id
      WHERE (LOWER(m.tenant_name) = LOWER($1)
          OR LOWER(REPLACE(m.tenant_name, ' ', '')) = LOWER(REPLACE($1, ' ', '')))
        ${groupClause}`,
    params
  );
  if (machines.rowCount === 0) return { queued: 0, skipped: 0 };

  const scope = group ? 'group' : 'all';
  let queued = 0;
  let skipped = 0;
  for (const row of machines.rows) {
    if ((await recentProbeCount(row.id)) >= PROBE_RATE_MAX_PER_WINDOW) {
      skipped++;
      continue;
    }
    await enqueueProbeForMachine(row.id, targets, issuedBy, scope);
    queued++;
  }
  return { queued, skipped };
};

// POST /api/fleet/probe-bulk  { group?: string, targets: string[] }
export const enqueueBulkProbeCommand = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved for bulk probe.' });
    }
    if (!(await probeEnabledForTenant(tenant))) {
      return res.status(403).json({ error: 'Remote endpoint probing is disabled for this tenant.' });
    }
    const v = validateProbeTargets(req.body?.targets);
    if (!v.ok) return res.status(400).json({ error: v.error });

    const group = (req.body?.group || '').toString().trim() || null;
    const { queued, skipped } = await enqueueProbesForScope(tenant, v.targets, req.user?.email || '', { group });
    if (queued > 0) {
      await recordProbeAudit(req.user?.email || '', group ? 'group' : 'all', tenant, v.targets, queued, req.ip);
    }
    res.json({
      success: true,
      queued,
      skipped,
      group,
      targets: v.targets,
      message: queued === 0
        ? (skipped > 0 ? 'All matching endpoints are rate-limited; try again shortly.' : 'No matching endpoints to probe.')
        : `Probe of ${v.targets.length} target(s) queued for ${queued} endpoint(s)${group ? ' in group ' + group : ''}${skipped > 0 ? ` (${skipped} rate-limited)` : ''}.`,
    });
  } catch (err: any) {
    console.error('Error queuing bulk probe command:', err);
    res.status(500).json({ error: 'Failed to queue bulk probe.' });
  }
};

// GET /api/fleet/probe-policy — current tenant kill-switch state.
export const getProbePolicy = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    res.json({ tenant, probeEnabled: await probeEnabledForTenant(tenant), maxTargetsPerCommand: MAX_TARGETS_PER_COMMAND });
  } catch (err: any) {
    console.error('Error reading probe policy:', err);
    res.status(500).json({ error: 'Failed to read probe policy.' });
  }
};

// PUT /api/fleet/probe-policy  { enabled: boolean } — tenant admin kill switch.
export const setProbePolicy = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const enabled = req.body?.enabled !== false;
    await pool.query(
      `INSERT INTO tenant_probe_policy (tenant_name, probe_enabled, updated_by, updated_at)
       VALUES ($1, $2, $3, NOW())
       ON CONFLICT (tenant_name) DO UPDATE SET probe_enabled = EXCLUDED.probe_enabled,
         updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
      [tenant, enabled, req.user?.email || '']
    );
    res.json({ success: true, tenant, probeEnabled: enabled });
  } catch (err: any) {
    console.error('Error updating probe policy:', err);
    res.status(500).json({ error: 'Failed to update probe policy.' });
  }
};

// ---- Recurring pull schedules (DEF-41) ----
export const listPullSchedules = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const { rows } = await pool.query(
      `SELECT id, tenant_name as "tenantName", group_name as "group", hour, minute, timezone, enabled,
              last_run_at as "lastRunAt", created_at as "createdAt"
         FROM pull_schedules
        WHERE LOWER(tenant_name) = LOWER($1)
        ORDER BY group_name NULLS FIRST, hour, minute`,
      [tenant]
    );
    res.json(rows);
  } catch (err: any) {
    console.error('Error listing pull schedules:', err);
    res.status(500).json({ error: 'Failed to list schedules.' });
  }
};

export const createPullSchedule = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const hour = parseInt(String(req.body?.hour), 10);
    const minute = parseInt(String(req.body?.minute ?? 0), 10);
    const group = (req.body?.group || '').toString().trim() || null;
    const timezone = (req.body?.timezone || 'UTC').toString().trim() || 'UTC';
    if (!(hour >= 0 && hour <= 23) || !(minute >= 0 && minute <= 59)) {
      return res.status(400).json({ error: 'hour must be 0-23 and minute 0-59.' });
    }
    // Validate the timezone is one Intl accepts (rejects typos before they silently fall back).
    try { new Intl.DateTimeFormat('en-US', { timeZone: timezone }); }
    catch { return res.status(400).json({ error: `Unknown timezone: ${timezone}` }); }

    const groupVal = group && group.toLowerCase() !== 'default' ? group : null;
    const id = 'sch-' + crypto.randomBytes(8).toString('hex');
    await pool.query(
      `INSERT INTO pull_schedules (id, tenant_name, group_name, hour, minute, timezone, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, true)`,
      [id, tenant, groupVal, hour, minute, timezone]
    );
    res.json({ success: true, id });
  } catch (err: any) {
    console.error('Error creating pull schedule:', err);
    res.status(500).json({ error: 'Failed to create schedule.' });
  }
};

export const deletePullSchedule = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const { id } = req.params;
    const r = await pool.query(
      'DELETE FROM pull_schedules WHERE id = $1 AND LOWER(tenant_name) = LOWER($2)',
      [id, tenant]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'Schedule not found.' });
    res.json({ success: true });
  } catch (err: any) {
    console.error('Error deleting pull schedule:', err);
    res.status(500).json({ error: 'Failed to delete schedule.' });
  }
};

export const togglePullSchedule = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const { id } = req.params;
    const enabled = !!req.body?.enabled;
    const r = await pool.query(
      'UPDATE pull_schedules SET enabled = $1 WHERE id = $2 AND LOWER(tenant_name) = LOWER($3)',
      [enabled, id, tenant]
    );
    if (r.rowCount === 0) return res.status(404).json({ error: 'Schedule not found.' });
    res.json({ success: true, enabled });
  } catch (err: any) {
    console.error('Error toggling pull schedule:', err);
    res.status(500).json({ error: 'Failed to update schedule.' });
  }
};

// ---- Workstation Groups (DEF-42) ----

// Ensure a (tenant, name) group row exists. Case-insensitive, no-op if present.
const ensureGroupRow = async (tenant: string, name: string): Promise<void> => {
  const clean = (name || '').trim();
  if (!clean || clean.toLowerCase() === 'default') return;
  const id = 'grp-' + crypto.randomBytes(8).toString('hex');
  // Explicit casts: $2/$3 appear both as insert values and inside LOWER(), so Postgres
  // needs the type pinned or it errors "inconsistent types deduced for parameter".
  await pool.query(
    `INSERT INTO fleet_groups (id, tenant_name, name)
       SELECT $1::varchar, $2::varchar, $3::varchar
      WHERE NOT EXISTS (
        SELECT 1 FROM fleet_groups WHERE LOWER(tenant_name) = LOWER($2::varchar) AND LOWER(name) = LOWER($3::varchar)
      )`,
    [id, tenant, clean]
  );
};

// GET /api/fleet/groups — admin-created groups UNION groups currently in use, with counts.
export const listFleetGroups = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const { rows } = await pool.query(
      `WITH used AS (
         SELECT ${EFFECTIVE_GROUP} AS name, COUNT(*)::int AS cnt
           FROM fleet_machines m
           LEFT JOIN fleet_tokens t ON m.token_id = t.id
          WHERE (LOWER(m.tenant_name) = LOWER($1)
              OR LOWER(REPLACE(m.tenant_name,' ','')) = LOWER(REPLACE($1,' ','')))
          GROUP BY 1
       ),
       defined AS (
         SELECT name FROM fleet_groups WHERE LOWER(tenant_name) = LOWER($1)
         UNION SELECT 'Default'
       )
       SELECT COALESCE(d.name, u.name) AS name, COALESCE(u.cnt, 0) AS count
         FROM defined d
         FULL OUTER JOIN used u ON LOWER(d.name) = LOWER(u.name)
        ORDER BY (LOWER(COALESCE(d.name, u.name)) = 'default') DESC, 1`,
      [tenant]
    );
    res.json(rows);
  } catch (err: any) {
    console.error('Error listing groups:', err);
    res.status(500).json({ error: 'Failed to list groups.' });
  }
};

// POST /api/fleet/groups { name }
export const createFleetGroup = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const name = (req.body?.name || '').toString().trim();
    if (!name) return res.status(400).json({ error: 'Group name is required.' });
    if (name.length > 120) return res.status(400).json({ error: 'Group name too long.' });
    if (name.toLowerCase() === 'default') return res.status(400).json({ error: '"Default" is reserved.' });
    await ensureGroupRow(tenant, name);
    res.json({ success: true, name });
  } catch (err: any) {
    console.error('Error creating group:', err);
    res.status(500).json({ error: 'Failed to create group.' });
  }
};

// DELETE /api/fleet/groups/:name — remove the definition; member machines fall back
// to their token tag / Default (their group_name override is cleared).
export const deleteFleetGroup = async (req: Request, res: Response) => {
  try {
    const tenant = getEffectiveTenant(req);
    if (!tenant || !canAccessTenant(req, tenant)) {
      return res.status(403).json({ error: 'Tenant could not be resolved.' });
    }
    const name = (req.params.name || '').toString().trim();
    if (!name || name.toLowerCase() === 'default') {
      return res.status(400).json({ error: 'Cannot delete this group.' });
    }
    await pool.query(
      'DELETE FROM fleet_groups WHERE LOWER(tenant_name) = LOWER($1) AND LOWER(name) = LOWER($2)',
      [tenant, name]
    );
    // Move every machine whose EFFECTIVE group is this one (explicit override OR its
    // enrollment token tag) to Default, so the deleted group truly disappears.
    await pool.query(
      `UPDATE fleet_machines SET group_name = 'Default'
         WHERE id IN (
           SELECT m.id FROM fleet_machines m LEFT JOIN fleet_tokens t ON m.token_id = t.id
            WHERE (LOWER(m.tenant_name) = LOWER($2)
                OR LOWER(REPLACE(m.tenant_name,' ','')) = LOWER(REPLACE($2,' ','')))
              AND LOWER(${EFFECTIVE_GROUP}) = LOWER($1)
         )`,
      [name, tenant]
    );
    // Also detach pull schedules targeting this group.
    await pool.query(
      'UPDATE pull_schedules SET group_name = NULL WHERE LOWER(tenant_name) = LOWER($1) AND LOWER(COALESCE(group_name,\'\')) = LOWER($2)',
      [tenant, name]
    );
    res.json({ success: true });
  } catch (err: any) {
    console.error('Error deleting group:', err);
    res.status(500).json({ error: 'Failed to delete group.' });
  }
};

// POST /api/fleet/machines/:machineId/group { group } — move a machine to a group.
// Empty/"Default" clears the override (falls back to token tag / Default).
export const setMachineGroup = async (req: Request, res: Response) => {
  try {
    const { machineId } = req.params;
    const raw = (req.body?.group ?? '').toString().trim();
    const owner = await pool.query(
      `SELECT COALESCE(NULLIF(m.tenant_name, ''), NULLIF(t.tenant_name, ''), t.name) AS tenant
         FROM fleet_machines m LEFT JOIN fleet_tokens t ON m.token_id = t.id
        WHERE m.id = $1`,
      [machineId]
    );
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant)) {
      return res.status(404).json({ error: 'Fleet machine not found.' });
    }
    const tenant = owner.rows[0].tenant;
    // Store the chosen group authoritatively. '' -> 'Default' (stored literally so it
    // overrides the enrollment token tag). EFFECTIVE_GROUP maps 'Default' back to Default.
    const val = raw || 'Default';
    if (val.toLowerCase() !== 'default') await ensureGroupRow(tenant, val);
    await pool.query('UPDATE fleet_machines SET group_name = $1 WHERE id = $2', [val, machineId]);
    res.json({ success: true, machineId, group: val });
  } catch (err: any) {
    console.error('Error setting machine group:', err);
    res.status(500).json({ error: 'Failed to set group.' });
  }
};

// DEF-38: the host agent polls this to pick up on-demand commands (e.g. an
// admin-triggered "scan now"). Authenticated by the fleet enrollment token;
// resolves the agent's machine and returns + marks its pending commands.
export const agentFetchCommands = async (req: Request, res: Response) => {
  try {
    let token = (req.headers['x-connector-token'] as string) || '';
    const auth = req.headers['authorization'];
    if (!token && auth && auth.startsWith('Bearer ')) token = auth.slice(7).trim();
    if (!token && req.body?.token) token = req.body.token;
    if (!token) return res.status(401).json({ error: 'Fleet enrollment token required.' });

    // Resolve tenant from the token (fleet token or license key).
    let tenant = '';
    const ft = await pool.query('SELECT tenant_name FROM fleet_tokens WHERE token = $1', [token]);
    if (ft.rows[0]?.tenant_name) tenant = ft.rows[0].tenant_name;
    else {
      const lic = await pool.query("SELECT tenant_name FROM admin_licenses WHERE UPPER(TRIM(license_key)) = UPPER(TRIM($1)) AND status != 'revoked'", [token]);
      if (lic.rows[0]?.tenant_name) tenant = lic.rows[0].tenant_name;
    }
    if (!tenant) return res.status(401).json({ error: 'Invalid enrollment token.' });

    const hwUuid = (req.body?.hardware_uuid || req.query.hardware_uuid || '').toString().trim();
    const host = (req.body?.hostname || req.query.hostname || '').toString().trim();
    const m = await pool.query(
      `SELECT id FROM fleet_machines
       WHERE LOWER(tenant_name) = LOWER($1)
         AND (
           ($2 <> '' AND hardware_uuid = $2)
           OR ($2 = '' AND (hardware_uuid IS NULL OR hardware_uuid = '') AND LOWER(hostname) = LOWER($3))
         )
       ORDER BY last_seen DESC LIMIT 1`,
      [tenant, hwUuid, host]
    );
    if (m.rowCount === 0) return res.json({ commands: [] });
    const machineId = m.rows[0].id;

    // Agents report their version with every poll (2.3.2+). After a push-upgrade
    // that is the first the server hears from the new build, so record it and
    // close the upgrade command now rather than at the next telemetry sync.
    const polledVersion = (req.body?.agent_version || '').toString().trim();
    if (/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(polledVersion)) {
      try {
        await pool.query(
          'UPDATE fleet_machines SET agent_version = $1 WHERE id = $2 AND agent_version IS DISTINCT FROM $1',
          [polledVersion, machineId]
        );
      } catch (verErr) {
        console.warn('Could not record polled agent version:', verErr);
      }
      await closeAppliedUpgrades(machineId, polledVersion);
    }

    const cmds = await pool.query(
      "SELECT id, command, details, COALESCE(args, '{}'::jsonb) AS args FROM fleet_commands WHERE machine_id = $1 AND status = 'pending' ORDER BY created_at ASC",
      [machineId]
    );
    if (cmds.rowCount && cmds.rowCount > 0) {
      const ids = cmds.rows.map(c => c.id);
      await pool.query("UPDATE fleet_commands SET status = 'dispatched' WHERE id = ANY($1)", [ids]);
    }
    // Each command carries its type (`command`) plus typed `args` (e.g. probe
    // targets). Older agents that read only `command` keep working unchanged.
    res.json({ machineId, commands: cmds.rows });
  } catch (err: any) {
    console.error('Error fetching agent commands:', err);
    res.status(500).json({ error: 'Failed to fetch commands.' });
  }
};

// Retrieve historical daily snapshots for a tenant
export const getTenantDailySnapshots = async (req: Request, res: Response) => {
  try {
    const { tenant } = req.params;
    const cleanTenant = (tenant || '').toLowerCase().trim();
    const result = await pool.query(`
      SELECT 
        id, tenant_name as "tenantName", 
        TO_CHAR(snapshot_date, 'YYYY-MM-DD') as "date",
        active_workstations as "activeWorkstations",
        total_assets as "totalAssets",
        vulnerable_assets as "vulnerableAssets",
        average_risk_score as "averageRiskScore",
        created_at as "createdAt"
      FROM fleet_daily_snapshots
      WHERE LOWER(tenant_name) = LOWER($1) 
         OR LOWER(REPLACE(tenant_name, ' ', '')) = LOWER(REPLACE($1, ' ', ''))
      ORDER BY snapshot_date ASC
      LIMIT 30;
    `, [cleanTenant]);

    res.json(result.rows);
  } catch (err: any) {
    console.error('Error fetching daily snapshots:', err);
    res.status(500).json({ error: 'Failed to fetch snapshots.' });
  }
};

/**
 * GET /api/cbom/fleet
 * Safe public cryptographic posture feed for landing page hero display.
 */
export const getPublicFleetPosture = async (_req: Request, res: Response) => {
  // PUBLIC marketing endpoint (no auth). It must NEVER return a real tenant's
  // live cryptographic inventory — doing so would publish a customer's security
  // weaknesses to anyone on the internet. Instead it returns an anonymized,
  // representative "sample enterprise" posture that demonstrates the product.
  const summary = {
    totalAssets: 1284,
    quantumVuln: 517,
    hndlExposed: 143,
    configFindings: 38,
    pqcReady: 226,
    riskScore: 57 // -> grade C+ (see calculatePostureMetrics mapping)
  };
  // Small anonymized sample for API consumers / the critical-finding drill-down.
  const assets = [
    { id: 'sample-edge-lb-01', type: 'tls_endpoint', name: 'edge-lb-01 · TLS cert', algorithm: 'RSA-2048', keySize: 2048, hashAlgorithm: 'SHA-256', isVulnerable: true, riskLevel: 'high', status: 'active' },
    { id: 'sample-api-gw-02', type: 'certificate', name: 'api-gateway-02 · leaf cert', algorithm: 'ECDSA-256', keySize: 256, hashAlgorithm: 'SHA-256', isVulnerable: true, riskLevel: 'high', status: 'active' },
    { id: 'sample-vpn-01', type: 'key_exchange', name: 'vpn-ipsec-01 · IKEv2', algorithm: 'ECDH secp256r1', keySize: 256, hashAlgorithm: 'SHA-256', isVulnerable: true, riskLevel: 'medium', status: 'active' },
    { id: 'sample-mtls-mesh', type: 'certificate', name: 'mtls-mesh · service identity', algorithm: 'X25519MLKEM768 (hybrid)', keySize: 768, hashAlgorithm: 'SHA-384', isVulnerable: false, riskLevel: 'low', status: 'active' },
    { id: 'sample-code-sign', type: 'signature', name: 'code-signing · release', algorithm: 'ML-DSA (Dilithium)', keySize: 0, hashAlgorithm: 'SHA-512', isVulnerable: false, riskLevel: 'low', status: 'active' },
    { id: 'sample-bastion-01', type: 'ssh_key', name: 'bastion-01 · host key', algorithm: 'RSA-4096', keySize: 4096, hashAlgorithm: 'SHA-256', isVulnerable: true, riskLevel: 'medium', status: 'active' }
  ];
  const machines = [
    { id: 'm-edge-lb-01', hostname: 'edge-lb-01', status: 'online', assetCount: 214 },
    { id: 'm-api-gw-02', hostname: 'api-gateway-02', status: 'online', assetCount: 187 },
    { id: 'm-vpn-01', hostname: 'vpn-ipsec-01', status: 'online', assetCount: 96 }
  ];
  res.json({ success: true, label: 'Sample Enterprise Fleet', summary, assets, machines });
};
