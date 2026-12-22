import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Bell, BellOff, Check, Copy, RefreshCw, Send } from 'lucide-react';

/**
 * Settings for certificate expiry alerts (GET/PUT /api/alerts/cert-expiry). The server
 * decides what is sent and when; this panel only edits where it goes.
 */

interface Outcome { reported: number; ok: boolean; detail: string }
interface Settings {
  enabled: boolean; emails: string[]; webhookUrl: string; webhookSecretSet: boolean;
  lastRun: { at: string; email?: Outcome; webhook?: Outcome } | null;
  webhookSecret?: string;
}

const card: React.CSSProperties = { background: 'rgba(0,0,0,0.22)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 10, padding: '0.9rem 1rem' };
const button: React.CSSProperties = { background: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.15)', borderRadius: 6, color: '#e2e8f0', padding: '0.45rem 0.8rem', fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 6 };
const primary: React.CSSProperties = { ...button, background: '#0e7490', borderColor: '#0e7490', color: '#fff' };
const input: React.CSSProperties = { width: '100%', boxSizing: 'border-box', background: '#0b1120', border: '1px solid rgba(255,255,255,0.15)', borderRadius: 6, color: '#e2e8f0', padding: '0.5rem 0.65rem', fontSize: '0.82rem' };
const label: React.CSSProperties = { display: 'block', fontWeight: 700, color: '#e2e8f0', marginBottom: 4 };
const hint: React.CSSProperties = { color: '#94a3b8', fontSize: '0.76rem', marginTop: 4 };

const when = (iso: string) => new Date(iso).toLocaleString();

/** The header button: shows at a glance whether alerts are on. */
export const CertExpiryAlertsButton: React.FC<{ tenant: string; open: boolean; onToggle: () => void; version: number }> = ({ tenant, open, onToggle, version }) => {
  const [on, setOn] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    fetch(`/api/alerts/cert-expiry?tenant=${encodeURIComponent(tenant)}`, { credentials: 'include' })
      .then(r => (r.ok ? r.json() : null)).then(d => { if (live) setOn(d ? !!d.enabled : null); }).catch(() => {});
    return () => { live = false; };
  }, [tenant, version]);
  return (
    <button style={button} onClick={onToggle} aria-expanded={open}>
      {on ? <Bell size={13} color="#4ade80" /> : <BellOff size={13} />} Expiry alerts{on === null ? '' : on ? ': on' : ': off'}
    </button>
  );
};

export const CertExpiryAlertsPanel: React.FC<{ tenant: string; onSaved: () => void }> = ({ tenant, onSaved }) => {
  const [saved, setSaved] = useState<Settings | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [emails, setEmails] = useState('');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<'load' | 'save' | 'test' | null>('load');
  const [secret, setSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [testResult, setTestResult] = useState<{ email?: Outcome; webhook?: Outcome } | null>(null);

  const url = `/api/alerts/cert-expiry?tenant=${encodeURIComponent(tenant)}`;
  const show = (s: Settings) => {
    setSaved(s);
    // A tenant that never saved anything starts with the switch on, ready to fill in.
    setEnabled(s.enabled || (!s.emails.length && !s.webhookUrl));
    setEmails(s.emails.join(', '));
    setWebhookUrl(s.webhookUrl);
  };

  const load = useCallback(async () => {
    setBusy('load'); setError(null);
    try {
      const res = await fetch(url, { credentials: 'include' });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      show(body);
    } catch (e: any) { setError(e.message || 'Could not load the alert settings.'); }
    setBusy(null);
  }, [url]);
  useEffect(() => { load(); }, [load]);

  // Saving starts a check on the server. Pick up its result without touching the form.
  const statusTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(statusTimer.current), []);
  const refreshStatusSoon = () => {
    window.clearTimeout(statusTimer.current);
    statusTimer.current = window.setTimeout(async () => {
      try {
        const res = await fetch(url, { credentials: 'include' });
        if (!res.ok) return;
        const body = await res.json();
        setSaved(prev => (prev ? { ...prev, lastRun: body.lastRun } : prev));
      } catch { /* the line appears the next time the panel opens */ }
    }, 6000);
  };

  const dirty = !!saved && (enabled !== saved.enabled || emails.trim() !== saved.emails.join(', ') || webhookUrl.trim() !== saved.webhookUrl);

  const save = async (rotateSecret = false) => {
    setBusy('save'); setError(null); setNotice(null); setTestResult(null);
    try {
      const res = await fetch(url, {
        method: 'PUT', credentials: 'include', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled, emails, webhookUrl: webhookUrl.trim(), rotateSecret }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.status === 403) throw new Error('Only a tenant administrator can change alert settings.');
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      show(body);
      setSecret(body.webhookSecret || null); setCopied(false);
      setNotice(body.enabled ? 'Saved. Certificates that are already due are being sent now.' : 'Saved. Alerts are off.');
      onSaved();
      if (body.enabled) refreshStatusSoon();
    } catch (e: any) { setError(e.message || 'Could not save.'); }
    setBusy(null);
  };

  const sendTest = async () => {
    setBusy('test'); setError(null); setNotice(null); setTestResult(null);
    try {
      const res = await fetch(`/api/alerts/cert-expiry/test?tenant=${encodeURIComponent(tenant)}`, { method: 'POST', credentials: 'include' });
      const body = await res.json().catch(() => ({}));
      if (res.status === 403) throw new Error('Only a tenant administrator can send a test.');
      if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
      setTestResult(body);
    } catch (e: any) { setError(e.message || 'Could not send the test.'); }
    setBusy(null);
  };

  const copy = async () => {
    try { await navigator.clipboard.writeText(secret || ''); setCopied(true); } catch { /* the field can still be selected by hand */ }
  };

  if (busy === 'load' && !saved) return <div role="status" style={{ ...card, color: '#94a3b8', marginBottom: '0.8rem' }}>Loading alert settings…</div>;
  if (!saved) return (
    <div role="alert" style={{ ...card, color: '#fca5a5', marginBottom: '0.8rem', display: 'flex', justifyContent: 'space-between', gap: '1rem', flexWrap: 'wrap' }}>
      {error}<button style={button} onClick={load}><RefreshCw size={13} /> Try again</button>
    </div>
  );

  const outcome = (name: string, o?: Outcome) => o && (
    <div style={{ color: o.ok ? '#4ade80' : '#fca5a5' }}>{name}: {o.ok ? o.detail : `failed. ${o.detail}`}</div>
  );
  const hasDestination = saved.emails.length > 0 || !!saved.webhookUrl;

  return (
    <form style={{ ...card, marginBottom: '0.9rem' }} onSubmit={e => { e.preventDefault(); save(); }}>
      <div style={{ fontWeight: 800, color: '#fff', marginBottom: 4 }}>Expiry alerts</div>
      <div style={{ color: '#94a3b8', marginBottom: '0.9rem' }}>
        You get one message when a certificate is expiring soon, one when it is expiring very soon, and one if it expires while still in use.
        New certificates are checked every hour. CA certificates and hosts that stopped reporting are not included.
      </div>

      <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: '0.9rem', cursor: 'pointer', color: '#e2e8f0', fontWeight: 700 }}>
        <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} /> Send expiry alerts
      </label>

      <div style={{ marginBottom: '0.9rem' }}>
        <label style={label} htmlFor="cert-alert-emails">Email addresses</label>
        <input id="cert-alert-emails" style={input} value={emails} onChange={e => setEmails(e.target.value)} placeholder="ops@example.com, security@example.com" autoComplete="off" />
        <div style={hint}>Up to 5, separated by commas.</div>
      </div>

      <div style={{ marginBottom: '0.9rem' }}>
        <label style={label} htmlFor="cert-alert-webhook">Webhook address (optional)</label>
        <input id="cert-alert-webhook" style={input} value={webhookUrl} onChange={e => setWebhookUrl(e.target.value)} placeholder="https://hooks.example.com/quarkshield" autoComplete="off" inputMode="url" />
        <div style={hint}>
          Must be a public https address. Each message is JSON, signed in the <code>X-QuarkShield-Signature</code> header.
          {saved.webhookSecretSet && !secret && ' A signing secret is set.'}
        </div>
      </div>

      {secret && (
        <div role="status" style={{ ...card, background: 'rgba(251,191,36,0.08)', marginBottom: '0.9rem' }}>
          <div style={{ fontWeight: 700, color: '#fbbf24', marginBottom: 4 }}>Copy the signing secret now. It is not shown again.</div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <input readOnly aria-label="Webhook signing secret" value={secret} onFocus={e => e.target.select()} style={{ ...input, flex: '1 1 260px', fontFamily: 'monospace' }} />
            <button type="button" style={button} onClick={copy}>{copied ? <Check size={13} /> : <Copy size={13} />} {copied ? 'Copied' : 'Copy'}</button>
          </div>
          <div style={hint}>
            The header is <code>t=&lt;time&gt;,v1=&lt;signature&gt;</code>. The signature is HMAC-SHA256 of <code>&lt;time&gt;.&lt;body&gt;</code> with this secret.
          </div>
        </div>
      )}

      {error && <div role="alert" style={{ color: '#fca5a5', marginBottom: '0.7rem' }}>{error}</div>}
      {notice && <div role="status" style={{ color: '#4ade80', marginBottom: '0.7rem' }}>{notice}</div>}
      {testResult && (
        <div role="status" style={{ marginBottom: '0.7rem' }}>
          {outcome('Test email', testResult.email)}{outcome('Test webhook', testResult.webhook)}
        </div>
      )}

      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <button type="submit" style={{ ...primary, opacity: dirty && !busy ? 1 : 0.5 }} disabled={!dirty || !!busy}>{busy === 'save' ? 'Saving…' : 'Save'}</button>
        <button type="button" style={{ ...button, opacity: hasDestination && !dirty && !busy ? 1 : 0.5 }} disabled={!hasDestination || dirty || !!busy} onClick={sendTest}
          title={dirty ? 'Save your changes first' : !hasDestination ? 'Save an email or webhook address first' : undefined}>
          <Send size={13} /> {busy === 'test' ? 'Sending…' : 'Send a test'}
        </button>
        {saved.webhookSecretSet && saved.webhookUrl && !dirty && (
          <button type="button" style={button} disabled={!!busy}
            onClick={() => { if (window.confirm('Replace the signing secret? Your receiver will reject messages until you give it the new one.')) save(true); }}>
            Replace signing secret
          </button>
        )}
      </div>

      {saved.lastRun && (
        <div style={{ ...hint, marginTop: '0.8rem' }}>
          Last alert: {when(saved.lastRun.at)}
          {outcome('Email', saved.lastRun.email)}{outcome('Webhook', saved.lastRun.webhook)}
        </div>
      )}
    </form>
  );
};
