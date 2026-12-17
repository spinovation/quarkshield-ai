/**
 * Probe-only agent uploads.
 *
 * After an on-demand probe the agent uploads just the endpoints it read. That says
 * nothing about the host's own keys, certificates and settings, so it must be merged
 * into what is known about the host instead of replacing it. PURE: no DB, no I/O.
 */
const PROBE_TYPE = 'network_probe';

/** An empty upload is a scan that found nothing, not a probe. */
export const isProbeOnlyUpload = (assets: any[]): boolean =>
  assets.length > 0 && assets.every(a => a?.type === PROBE_TYPE);

/** The endpoint ("host:port") a probe result describes. */
const endpointOf = (asset: any): string => String(asset?.path || '').trim().toLowerCase();

/** Whether `stored` is an earlier reading of an endpoint that `upload` has read again. */
export const supersededBy = (upload: any[]) => {
  const endpoints = new Set(upload.map(endpointOf));
  return (stored: any): boolean => stored?.type === PROBE_TYPE && endpoints.has(endpointOf(stored));
};

/** Machine totals over its findings. Only vulnerable findings count towards risk. */
export const tallyMachineRisk = (assets: Array<{ is_vulnerable: boolean; risk_level: string | null }>) => {
  let vulnerable = 0, critical = 0, high = 0, medium = 0;
  for (const a of assets) {
    if (!a.is_vulnerable) continue;
    vulnerable++;
    if (a.risk_level === 'critical') critical++;
    else if (a.risk_level === 'high') high++;
    else if (a.risk_level === 'medium') medium++;
  }
  return {
    total: assets.length,
    vulnerable,
    riskScore: Math.min(100, critical * 25 + high * 15 + medium * 5),
    riskLevel: critical > 0 ? 'critical' : high > 0 ? 'high' : medium > 0 ? 'medium' : 'secure',
  };
};
