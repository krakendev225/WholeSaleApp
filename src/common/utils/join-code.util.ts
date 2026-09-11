import * as crypto from 'crypto';

/**
 * Generates an unambiguous, human-readable 8-character uppercase alphanumeric join code.
 * Excludes confusing and profane-forming characters: 0, O, 1, I, L, U.
 * Canonical 30-character set: 23456789ABCDEFGHJKMNPQRSTVWXYZ
 */
export const JOIN_CODE_CHARSET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';

export function generateJoinCode(length = 8): string {
  const bytes = crypto.randomBytes(length);
  let result = '';
  for (let i = 0; i < length; i++) {
    result += JOIN_CODE_CHARSET[bytes[i] % JOIN_CODE_CHARSET.length];
  }
  return result;
}

export function isValidJoinCodeFormat(code: string): boolean {
  if (!code || code.length < 6 || code.length > 8) {
    return false;
  }
  const regex = new RegExp(`^[${JOIN_CODE_CHARSET}]+$`);
  return regex.test(code.toUpperCase());
}
