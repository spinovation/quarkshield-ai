import { atRestKeys, sealWith, openWith, isSealedValue, needsReseal as needsResealValue } from './atRestKey';

/**
 * Symmetric encryption for secrets stored at rest (connector credentials that
 * cannot be keyless, e.g. a HashiCorp Vault token / AppRole secret_id or an
 * Azure service-principal client secret). AES-256-GCM with a key derived by
 * HKDF-SHA-256 from CONNECTOR_ENC_KEY (falls back to TWO_FACTOR_ENC_KEY /
 * JWT_SECRET). Records written before the HKDF change (v1) still open. Prefer
 * keyless auth where the provider supports it and avoid storing secrets at all.
 */

const keys = atRestKeys(
  'connector',
  ['CONNECTOR_ENC_KEY', 'TWO_FACTOR_ENC_KEY', 'JWT_SECRET'],
  'dev-insecure-connector-key',
);

export const seal = (plain: string): string => sealWith(keys, plain);

export const open = (stored: string | null | undefined): string | null => openWith(keys, stored);

export const isSealed = (v: string | null | undefined): boolean => isSealedValue(v);

/** True when a stored value opens but should be written again in the current form. */
export const needsReseal = (v: string | null | undefined): boolean => needsResealValue(v);
