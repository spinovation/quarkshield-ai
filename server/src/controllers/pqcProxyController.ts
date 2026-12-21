import { Request, Response } from 'express';
import pool from '../config/db';
import crypto from 'crypto';
import tls from 'tls';
import net from 'net';
import { assertPublicHost, resolvePublicHost } from '../utils/ssrf';
import { nginxHybridServer, dockerComposeHybridProxy } from '../lib/hybridTlsTemplates';
import { canAccessTenant, resolveWriteTenant, scopedTenant, denyUnscoped } from '../middleware/auth';

/**
 * Derive real KEM crypto metadata from the gateway's CONFIGURED tls curve.
 * A hybrid ML-KEM curve is quantum-safe; a classical-only curve is flagged
 * vulnerable so a mis-configured gateway surfaces correctly in the CBOM.
 */
export const parseHybridCurve = (tlsCurve: string): {
  algorithm: string; keySize: number; isVulnerable: boolean; riskLevel: string; recommendation: string;
} => {
  const c = (tlsCurve || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const kem = c.match(/MLKEM(512|768|1024)?/);
  if (kem) {
    const size = Number(kem[1] || 768);
    const classical = c.includes('X25519') ? 'X25519' : c.includes('P256') ? 'P-256' : c.includes('P384') ? 'P-384' : '';
    return {
      algorithm: classical ? `ML-KEM-${size} + ${classical} (Hybrid)` : `ML-KEM-${size}`,
      keySize: size, isVulnerable: false, riskLevel: 'secure',
      recommendation: `NIST FIPS 203 (ML-KEM) ${classical ? 'hybrid ' : ''}key exchange. Quantum-safe once deployed and confirmed by a live handshake.`,
    };
  }
  // Pre-standard Kyber-named hybrids (X25519Kyber768, P256Kyber768) are ML-KEM and quantum-safe.
  if (c.includes('KYBER')) {
    const ksz = c.includes('1024') ? 1024 : c.includes('512') ? 512 : 768;
    return { algorithm: `${tlsCurve} (Hybrid ML-KEM/Kyber)`, keySize: ksz, isVulnerable: false, riskLevel: 'secure', recommendation: 'Pre-standard Kyber (now ML-KEM) hybrid key exchange. Quantum-safe.' };
  }
  // Empty/unknown curve: do not assert classical — report unknown, not a false alarm.
  if (!c) {
    return { algorithm: 'unknown', keySize: 0, isVulnerable: true, riskLevel: 'unknown', recommendation: 'The gateway curve could not be determined; verify it is a hybrid X25519MLKEM768 group.' };
  }
  // Classical-only key exchange — vulnerable to Harvest-Now-Decrypt-Later.
  const keySize = c.includes('SECP384') || c.includes('P384') ? 384 : c.includes('SECP521') || c.includes('P521') ? 521 : c.includes('SECP256') || c.includes('P256') ? 256 : 256;
  return { algorithm: `${tlsCurve || 'X25519'} (classical)`, keySize, isVulnerable: true, riskLevel: 'high', recommendation: 'Gateway is configured with a classical-only key-exchange curve. Switch to a hybrid X25519MLKEM768 curve (OpenSSL 3.5+) to be quantum-safe.' };
};

/**
 * Classify a MEASURED upstream by its negotiated key-exchange group. Quantum
 * exposure is decided by the KE group (Shor breaks classical ECDH/DH), never by
 * the TLS version — TLS 1.3 with classical X25519 is fully exposed to
 * Harvest-Now-Decrypt-Later. An unreadable group is treated as exposed, never
 * as safe.
 */
const classifyGroup = (group?: string): { isVulnerable: boolean; riskLevel: string; note: string } => {
  const g = (group || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!g) {
    return { isVulnerable: true, riskLevel: 'unknown', note: 'The negotiated key-exchange group could not be read; treat the upstream as quantum-exposed until verified. Terminate hybrid PQC TLS at the QuarkShield gateway.' };
  }
  if (g.includes('MLKEM') || g.includes('KYBER')) {
    return { isVulnerable: false, riskLevel: 'secure', note: 'Upstream negotiated a hybrid ML-KEM key-exchange group; it is quantum-safe.' };
  }
  return { isVulnerable: true, riskLevel: 'high', note: 'Upstream negotiated a classical key-exchange group (Shor-breakable). Regardless of TLS version, this traffic is exposed to Harvest-Now-Decrypt-Later; terminate hybrid PQC TLS at the QuarkShield gateway.' };
};

/**
 * Syndicate a proxy gateway's crypto into the CBOM `assets` inventory.
 * Values are derived from the gateway's real configured curve (not hardcoded).
 * When `measured` is supplied (from an actual upstream TLS handshake in
 * testProxyHandshake), an additional measured "upstream TLS" asset is recorded
 * reflecting the legacy backend traffic the gateway fronts.
 */
export const syndicateProxyToAssets = async (
  id: string, name: string, listenPort: number, upstreamUrl: string, tlsCurve: string, tenantName: string,
  measured?: { protocol?: string; cipher?: string; group?: string }
) => {
  try {
    const kemId = ('ast-prx-kem-' + id).substring(0, 64);
    const kem = parseHybridCurve(tlsCurve);

    // 1. KEM / ingress key-exchange asset, derived from the configured curve.
    await pool.query(`
      INSERT INTO assets (
        id, type, name, path, algorithm, key_size, is_vulnerable, risk_level, status, description, recommendation, source, source_ref, tenant_name, purpose
      ) VALUES ($1, 'protocol', $2, $3, $4, $5, $6, $7, 'planned', $8, $9, 'pqc_proxy', $10, $11, 'key_establishment')
      ON CONFLICT (id) DO UPDATE SET
        name = EXCLUDED.name,
        path = EXCLUDED.path,
        algorithm = EXCLUDED.algorithm,
        key_size = EXCLUDED.key_size,
        is_vulnerable = EXCLUDED.is_vulnerable,
        risk_level = EXCLUDED.risk_level,
        description = EXCLUDED.description,
        recommendation = EXCLUDED.recommendation,
        tenant_name = EXCLUDED.tenant_name,
        purpose = EXCLUDED.purpose,
        updated_at = NOW()
    `, [
      kemId,
      `${name} (Ingress TLS 1.3 Key Exchange)`,
      `Ingress Port :${listenPort} -> ${upstreamUrl}`,
      kem.algorithm,
      kem.keySize,
      kem.isVulnerable,
      kem.riskLevel,
      `QuarkShield hybrid TLS gateway CONFIGURED with curve "${tlsCurve || 'X25519MLKEM768'}" for ${name}. Status is 'planned' until the generated proxy config is deployed and a live hybrid handshake is confirmed — it does not yet protect traffic.`,
      kem.recommendation,
      name,
      tenantName
    ]);

    // 2. Measured upstream TLS asset — only when we actually probed the upstream.
    if (measured && (measured.cipher || measured.protocol)) {
      const upId = ('ast-prx-up-' + id).substring(0, 64);
      const proto = measured.protocol || 'unknown';
      const grp = classifyGroup(measured.group);
      const groupLabel = measured.group || 'key-exchange group not reported';
      await pool.query(`
        INSERT INTO assets (
          id, type, name, path, algorithm, is_vulnerable, risk_level, status, description, recommendation, source, source_ref, tenant_name, purpose
        ) VALUES ($1, 'protocol', $2, $3, $4, $5, $6, 'active', $7, $8, 'pqc_proxy', $9, $10, 'key_establishment')
        ON CONFLICT (id) DO UPDATE SET
          name = EXCLUDED.name,
          path = EXCLUDED.path,
          algorithm = EXCLUDED.algorithm,
          is_vulnerable = EXCLUDED.is_vulnerable,
          risk_level = EXCLUDED.risk_level,
          description = EXCLUDED.description,
          recommendation = EXCLUDED.recommendation,
          tenant_name = EXCLUDED.tenant_name,
          purpose = EXCLUDED.purpose,
          updated_at = NOW()
      `, [
        upId,
        `${name} Upstream TLS (measured)`,
        upstreamUrl,
        `${groupLabel}${proto !== 'unknown' ? ' / ' + proto : ''}${measured.cipher ? ' / ' + measured.cipher : ''}`,
        grp.isVulnerable,
        grp.riskLevel,
        `Measured upstream negotiation for ${upstreamUrl}: key-exchange ${groupLabel}${proto !== 'unknown' ? ', ' + proto : ''}${measured.cipher ? ', ' + measured.cipher : ''}. Quantum exposure is judged by the key-exchange group, not the TLS version.`,
        grp.note,
        name,
        tenantName
      ]);
    }
  } catch (e) {
    console.warn('Failed to syndicate proxy to assets:', e);
  }
};

export const getProxies = async (req: Request, res: Response) => {
  try {
    const tenant = scopedTenant(req);
    if (!tenant) return denyUnscoped(res);
    const result = await pool.query(
      'SELECT * FROM pqc_proxies WHERE LOWER(tenant_name) = LOWER($1) ORDER BY created_at DESC',
      [tenant]
    );

    // Auto-syndicate all active proxies into CBOM assets
    for (const p of result.rows) {
      syndicateProxyToAssets(p.id, p.name, p.listen_port, p.upstream_url, p.tls_curve, p.tenant_name).catch(() => {});
    }

    res.json(result.rows);
  } catch (err: any) {
    console.error('Error fetching PQC proxies:', err);
    res.status(500).json({ error: 'Failed to retrieve PQC proxies.' });
  }
};

export const createProxy = async (req: Request, res: Response) => {
  try {
    const {
      tenantName = '',
      name,
      listenPort = 8443,
      upstreamUrl = 'http://127.0.0.1:8080',
      tlsCurve = 'X25519MLKEM768'
    } = req.body;

    if (!name || !listenPort || !upstreamUrl) {
      return res.status(400).json({ error: 'Gateway name, listen port, and upstream URL are required.' });
    }

    const id = 'prx-' + crypto.randomUUID().substring(0, 8);
    // Pin to the session's tenant; a body tenantName cannot target another tenant.
    // M4: reject empty-tenant writes rather than silently defaulting to any tenant.
    const cleanTenant = (resolveWriteTenant(req, tenantName) || '').toLowerCase().trim();
    if (!cleanTenant) return res.status(400).json({ error: 'Unable to resolve a tenant for this request.' });

    await pool.query(`
      INSERT INTO pqc_proxies (
        id, tenant_name, name, listen_port, upstream_url, tls_curve, 
        status, handshake_count, active_connections, cert_expiry
      ) VALUES ($1, $2, $3, $4, $5, $6, 'planned', 0, 0, NULL)
    `, [id, cleanTenant, name, Number(listenPort), upstreamUrl, tlsCurve]);

    // Syndicate to CBOM assets
    await syndicateProxyToAssets(id, name, Number(listenPort), upstreamUrl, tlsCurve, cleanTenant);

    res.status(201).json({
      success: true,
      proxyId: id,
      message: `Gateway '${name}' saved as planned. Deploy the generated configuration on your own server to start protecting traffic.`
    });
  } catch (err: any) {
    console.error('Error creating PQC proxy:', err);
    res.status(500).json({ error: 'Failed to save PQC proxy: ' + err.message });
  }
};

export const toggleProxyState = async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    // QuarkShield does not run the proxy, so this records what the customer says
    // about their own deployment. It is not a measured state.
    const { status } = req.body; // 'planned' | 'deployed'
    const cleanStatus = status === 'deployed' ? 'deployed' : 'planned';

    const owner = await pool.query('SELECT tenant_name FROM pqc_proxies WHERE id = $1', [id]);
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant_name)) {
      return res.status(404).json({ error: 'Proxy instance not found.' });
    }

    const result = await pool.query(
      'UPDATE pqc_proxies SET status = $1, last_active_at = NOW() WHERE id = $2 RETURNING *',
      [cleanStatus, id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Proxy instance not found.' });
    }

    res.json({
      success: true,
      proxy: result.rows[0],
      message: `Gateway marked as ${cleanStatus}.`
    });
  } catch (err: any) {
    console.error('Error toggling proxy state:', err);
    res.status(500).json({ error: 'Failed to update proxy status.' });
  }
};

export const deleteProxy = async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const owner = await pool.query('SELECT tenant_name FROM pqc_proxies WHERE id = $1', [id]);
    if (owner.rowCount === 0 || !canAccessTenant(req, owner.rows[0].tenant_name)) {
      return res.status(404).json({ error: 'Proxy instance not found.' });
    }
    const result = await pool.query('DELETE FROM pqc_proxies WHERE id = $1', [id]);
    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'Proxy instance not found.' });
    }

    // Clean up syndicated CBOM assets (KEM, measured upstream, and legacy cert row).
    const kemId = ('ast-prx-kem-' + id).substring(0, 64);
    const upId = ('ast-prx-up-' + id).substring(0, 64);
    const crtId = ('ast-prx-crt-' + id).substring(0, 64);
    await pool.query("DELETE FROM assets WHERE source = 'pqc_proxy' AND id IN ($1, $2, $3)", [kemId, upId, crtId]).catch(() => {});

    res.json({ success: true, message: 'Proxy gateway successfully deleted.' });
  } catch (err: any) {
    console.error('Error deleting proxy:', err);
    res.status(500).json({ error: 'Failed to delete proxy.' });
  }
};

/**
 * Validate a proxy gateway's upstream target (DEF-51/52).
 *
 * This is a config-generate + validate feature: QuarkShield does not run the
 * proxy, it generates nginx/Envoy config the customer deploys. "Validate" now
 * does a real check of the configured upstream rather than returning a canned
 * handshake:
 *  - upstream reachable over TCP (and, for https upstreams on a public host, the
 *    real negotiated TLS protocol/cipher is reported);
 *  - internal/loopback upstreams (the common case for a terminating proxy) are
 *    format-validated only, since the server must not open connections to
 *    internal hosts on a caller's behalf (SSRF).
 */
export const testProxyHandshake = async (req: Request, res: Response) => {
  try {
    const { id } = req.params;
    const lookup = await pool.query('SELECT * FROM pqc_proxies WHERE id = $1', [id]);
    if (lookup.rowCount === 0) {
      return res.status(404).json({ error: 'Proxy instance not found.' });
    }
    const p = lookup.rows[0];
    if (!canAccessTenant(req, p.tenant_name)) {
      return res.status(404).json({ error: 'Proxy instance not found.' });
    }

    let upstream: URL;
    try { upstream = new URL(p.upstream_url); }
    catch { return res.status(400).json({ success: false, error: `Upstream URL is not valid: ${p.upstream_url}` }); }

    const port = upstream.port ? Number(upstream.port) : (upstream.protocol === 'https:' ? 443 : 80);

    // Internal/loopback upstream: validate config only (do not connect — SSRF).
    let isPublic = true;
    let pinnedAddress = upstream.hostname;
    try { pinnedAddress = await resolvePublicHost(upstream.hostname); } catch { isPublic = false; }

    if (!isPublic) {
      return res.json({
        success: true, proxyId: id, name: p.name, listenPort: p.listen_port, upstreamUrl: p.upstream_url,
        validation: 'config-valid',
        message: `Config is valid. Upstream ${upstream.hostname}:${port} is internal, so the live PQC handshake must be verified where the generated proxy config is deployed.`,
        recommendedCurve: p.tls_curve || 'X25519MLKEM768',
      });
    }

    // Public upstream: do a real TLS/TCP probe and report what actually negotiated.
    const started = Date.now();
    const result = await probeUpstream(upstream.hostname, port, upstream.protocol === 'https:', pinnedAddress);
    await pool.query('UPDATE pqc_proxies SET handshake_count = handshake_count + 1 WHERE id = $1', [id]);

    // Record the real measured upstream negotiation into the CBOM inventory.
    if (result.reachable && (result.cipher || result.protocol)) {
      await syndicateProxyToAssets(
        p.id, p.name, p.listen_port, p.upstream_url, p.tls_curve, p.tenant_name,
        { protocol: result.protocol, cipher: result.cipher, group: result.group }
      );
    }

    return res.json({
      success: true, proxyId: id, name: p.name, listenPort: p.listen_port, upstreamUrl: p.upstream_url,
      validation: 'target-reachable',
      reachable: result.reachable,
      negotiatedProtocol: result.protocol,
      negotiatedGroup: result.group || null,
      quantumExposed: result.reachable ? classifyGroup(result.group).isVulnerable : null,
      cipherSuite: result.cipher,
      latencyMs: Date.now() - started,
      recommendedCurve: p.tls_curve || 'X25519MLKEM768',
      message: result.reachable
        ? `Upstream reachable. ${result.protocol ? 'Negotiated ' + result.protocol : ''}`.trim()
        : `Upstream ${upstream.hostname}:${port} did not respond.`,
    });
  } catch (err: any) {
    console.error('Error validating proxy target:', err);
    res.status(500).json({ error: 'Failed to validate proxy target: ' + err.message });
  }
};

type ProbeResult = { reachable: boolean; protocol?: string; cipher?: string; group?: string };

/** Probe an upstream: TLS handshake for https, plain TCP connect otherwise. */
const probeUpstream = (host: string, port: number, https: boolean, connectTo: string = host): Promise<ProbeResult> =>
  new Promise((resolve) => {
    let done = false;
    const finish = (r: ProbeResult) => { if (!done) { done = true; resolve(r); } };
    if (https) {
      const socket = tls.connect({ host: connectTo, port, servername: host, rejectUnauthorized: false, timeout: 6000 }, () => {
        const proto = socket.getProtocol() || undefined;
        const cipher = socket.getCipher()?.name;
        // The negotiated key-exchange group is what determines quantum exposure
        // (Harvest-Now-Decrypt-Later), NOT the TLS version. Read it explicitly.
        let group: string | undefined;
        try {
          const ek = socket.getEphemeralKeyInfo() as any;
          if (ek && (ek.name || ek.type)) {
            group = ek.name || (ek.size ? `${ek.type}-${ek.size}` : ek.type);
          }
        } catch { /* older runtimes may not expose it */ }
        socket.end();
        finish({ reachable: true, protocol: proto || undefined, cipher, group });
      });
      socket.on('error', () => finish({ reachable: false }));
      socket.on('timeout', () => { socket.destroy(); finish({ reachable: false }); });
    } else {
      const socket = net.connect({ host: connectTo, port, timeout: 6000 }, () => { socket.end(); finish({ reachable: true }); });
      socket.on('error', () => finish({ reachable: false }));
      socket.on('timeout', () => { socket.destroy(); finish({ reachable: false }); });
    }
  });

export const getProxyTemplate = async (req: Request, res: Response) => {
  try {
    const { format = 'nginx' } = req.params;
    const rawPort = req.query.port;
    const rawUpstream = req.query.upstream;

    // DEF-52: sanitize query values before interpolating them into generated
    // config, so a crafted link cannot inject directives into the template.
    const portNum = parseInt(String(rawPort ?? ''), 10);
    const port = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? portNum : 8443;
    let upstream = 'http://127.0.0.1:8080';
    if (rawUpstream !== undefined) {
      try {
        const u = new URL(String(rawUpstream));
        if (u.protocol === 'http:' || u.protocol === 'https:') upstream = u.origin;
      } catch { /* keep default on invalid URL */ }
    }

    if (format === 'nginx') {
      const config = nginxHybridServer({ port, upstream });
      return res.type('text/plain').send(config);
    }

    if (format === 'docker-compose') {
      const compose = dockerComposeHybridProxy(port);
      return res.type('text/yaml').send(compose);
    }

    if (format === 'envoy') {
      const envoy = `static_resources:
  listeners:
  - name: pqc_ingress_listener
    address:
      socket_address:
        address: 0.0.0.0
        port_value: ${port}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_3
              ecdh_curves:
              - "X25519MLKEM768"
              - "X25519"
            tls_certificates:
            - certificate_chain: { filename: "/etc/quarkshield/certs/gateway.crt" }
              private_key: { filename: "/etc/quarkshield/certs/gateway.key" }
      filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: pqc_ingress
          route_config:
            name: local_route
            virtual_hosts:
            - name: local_service
              domains: ["*"]
              routes:
              - match: { prefix: "/" }
                route: { cluster: upstream_service }
  clusters:
  - name: upstream_service
    connect_timeout: 0.25s
    type: LOGICAL_DNS
    dns_lookup_family: V4_ONLY
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: upstream_service
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: 127.0.0.1
                port_value: 8080
`;
      return res.type('text/yaml').send(envoy);
    }

    res.status(400).json({ error: "Unsupported format. Supported: 'nginx', 'docker-compose', 'envoy'" });
  } catch (err: any) {
    console.error('Error generating proxy template:', err);
    res.status(500).json({ error: 'Failed to generate proxy template.' });
  }
};
