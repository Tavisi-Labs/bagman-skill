/**
 * Bagman TypeScript Secret Client
 *
 * Subprocess bridge to the Python bagman secret manager.
 * Calls python3 with inline script to avoid TS runtime deps on Python packages.
 */

import { execFileSync } from 'child_process';
import { resolve } from 'path';

const BAGMAN_DIR = resolve(__dirname, '..');

/**
 * Retrieve a secret by key from the bagman secret manager.
 *
 * Tries backends in priority order: 1password > keychain > encrypted_file > env.
 * The env backend supports legacy env var names (e.g., BOT_PRIVATE_KEY).
 *
 * @param key - Secret name (e.g., "bot-private-key", "venice-api-key")
 * @returns Secret value
 * @throws Error if secret not found or python3 unavailable
 */
export function getSecret(key: string): string {
  // Sanitize key to prevent injection in the inline script
  const safeKey = key.replace(/[^a-zA-Z0-9_-]/g, '');
  if (safeKey !== key) {
    throw new Error(`Invalid key name: only alphanumeric, hyphens, and underscores allowed`);
  }

  const script = [
    `import sys; sys.path.insert(0, '${BAGMAN_DIR}')`,
    `from bagman import get_secret`,
    `print(get_secret('${safeKey}'), end='')`,
  ].join('\n');

  try {
    return execFileSync('python3', ['-c', script], {
      encoding: 'utf-8',
      timeout: 5000,
      env: process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
  } catch (err: any) {
    const stderr = err.stderr?.toString() || '';
    if (stderr.includes('SecretNotFoundError')) {
      throw new Error(`Secret '${safeKey}' not found`);
    }
    throw new Error(`bagman getSecret failed: ${stderr.slice(0, 200)}`);
  }
}

/**
 * Validate an ETH private key format.
 *
 * @param key - Hex key string (with or without 0x prefix)
 * @returns { valid: boolean, reason: string }
 */
export function validateEthKey(key: string): { valid: boolean; reason: string } {
  // Only allow hex chars and 0x prefix to prevent injection
  const safeKey = key.replace(/[^a-fA-F0-9x]/g, '');
  if (safeKey !== key) {
    return { valid: false, reason: 'Key contains invalid characters' };
  }

  const script = [
    `import sys, json; sys.path.insert(0, '${BAGMAN_DIR}')`,
    `from bagman import KeyValidator`,
    `v, r = KeyValidator.validate_eth_key('${safeKey}')`,
    `print(json.dumps({"valid": v, "reason": r}), end='')`,
  ].join('\n');

  try {
    const result = execFileSync('python3', ['-c', script], {
      encoding: 'utf-8',
      timeout: 5000,
      env: process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return JSON.parse(result);
  } catch (err: any) {
    return { valid: false, reason: `Validation failed: ${err.message?.slice(0, 100)}` };
  }
}

/**
 * List all available secret keys (not values).
 *
 * @returns Array of key names
 */
export function listSecrets(): string[] {
  const script = [
    `import sys, json; sys.path.insert(0, '${BAGMAN_DIR}')`,
    `from bagman import list_secrets`,
    `print(json.dumps(list_secrets()), end='')`,
  ].join('\n');

  try {
    const result = execFileSync('python3', ['-c', script], {
      encoding: 'utf-8',
      timeout: 5000,
      env: process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return JSON.parse(result);
  } catch {
    return [];
  }
}
