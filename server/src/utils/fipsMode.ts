import crypto from 'crypto';

/**
 * Whether Node's cryptography is running with the OpenSSL FIPS provider active
 * (node --force-fips / --enable-fips, or an OpenSSL config that turns it on).
 * This reports the runtime state only. It says nothing about which validated
 * module is installed; that is a property of the deployment image.
 */
export const fipsModeEnabled = (): boolean => {
  try {
    return crypto.getFips() === 1;
  } catch {
    return false;
  }
};
