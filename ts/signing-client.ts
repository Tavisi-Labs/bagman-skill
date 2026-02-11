/**
 * Bagman Signing Proxy — TypeScript Client
 *
 * Creates a viem-compatible Account that delegates signing to the
 * bagman signing proxy daemon over a Unix domain socket.
 *
 * Usage:
 *   import { createProxyAccount } from '../../../bagman-skill/ts/signing-client.js';
 *   const account = createProxyAccount('bot-private-key');
 *   const walletClient = createWalletClient({ account, chain, transport });
 */

import net from 'net';
import { toAccount } from 'viem/accounts';
import type { LocalAccount } from 'viem/accounts';
import type {
  Address,
  Hash,
  Hex,
  SerializeTransactionFn,
  SignableMessage,
  TransactionSerializable,
  TypedDataDefinition,
} from 'viem';
import { serializeTransaction, keccak256 } from 'viem';

const DEFAULT_SOCKET_PATH = '/var/run/bagman/signing.sock';
const TIMEOUT_MS = 10_000;

interface ProxyResponse {
  id: string;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

/**
 * Send a JSON-line request to the signing proxy and return the parsed result.
 */
function requestSync(
  socketPath: string,
  method: string,
  params: Record<string, unknown>,
): Record<string, unknown> {
  return new Promise<Record<string, unknown>>((resolve, reject) => {
    const id = `ts-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const payload = JSON.stringify({ id, method, params }) + '\n';

    const sock = net.createConnection({ path: socketPath }, () => {
      sock.write(payload);
    });

    let data = '';
    sock.setTimeout(TIMEOUT_MS);

    sock.on('data', (chunk) => {
      data += chunk.toString();
      if (data.includes('\n')) {
        sock.destroy();
      }
    });

    sock.on('end', () => {
      try {
        const resp: ProxyResponse = JSON.parse(data.trim());
        if (resp.error) {
          reject(new Error(`SigningProxy error ${resp.error.code}: ${resp.error.message}`));
        } else {
          resolve(resp.result ?? {});
        }
      } catch (e) {
        reject(new Error(`Failed to parse proxy response: ${data.slice(0, 200)}`));
      }
    });

    sock.on('timeout', () => {
      sock.destroy();
      reject(new Error('SigningProxy request timed out'));
    });

    sock.on('error', (err) => {
      reject(new Error(`SigningProxy connection failed: ${err.message}`));
    });
  }) as unknown as Record<string, unknown>;
}

/**
 * Async version of requestSync for use in sign* methods.
 */
async function proxyRequest(
  socketPath: string,
  method: string,
  params: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  return new Promise<Record<string, unknown>>((resolve, reject) => {
    const id = `ts-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const payload = JSON.stringify({ id, method, params }) + '\n';

    const sock = net.createConnection({ path: socketPath }, () => {
      sock.write(payload);
    });

    let data = '';
    sock.setTimeout(TIMEOUT_MS);

    sock.on('data', (chunk) => {
      data += chunk.toString();
      if (data.includes('\n')) {
        sock.destroy();
      }
    });

    sock.on('end', () => {
      try {
        const resp: ProxyResponse = JSON.parse(data.trim());
        if (resp.error) {
          reject(new Error(`SigningProxy error ${resp.error.code}: ${resp.error.message}`));
        } else {
          resolve(resp.result ?? {});
        }
      } catch (e) {
        reject(new Error(`Failed to parse proxy response: ${data.slice(0, 200)}`));
      }
    });

    sock.on('timeout', () => {
      sock.destroy();
      reject(new Error('SigningProxy request timed out'));
    });

    sock.on('error', (err) => {
      reject(new Error(`SigningProxy connection failed: ${err.message}`));
    });
  });
}

/**
 * Get the address for a key name synchronously (blocks via execFileSync fallback).
 * Used during account creation since viem needs the address upfront.
 */
function getAddressSync(socketPath: string, keyName: string): Address {
  const { execFileSync } = require('child_process');
  const script = `
import socket, json, sys, uuid
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(5)
sock.connect('${socketPath.replace(/'/g, "\\'")}')
req = json.dumps({"id": str(uuid.uuid4()), "method": "get_address", "params": {"key_name": "${keyName.replace(/[^a-zA-Z0-9_-]/g, '')}"}}) + "\\n"
sock.sendall(req.encode())
data = b""
while True:
    chunk = sock.recv(4096)
    if not chunk: break
    data += chunk
    if b"\\n" in data: break
sock.close()
resp = json.loads(data.decode().strip())
if "error" in resp: sys.exit(1)
print(resp["result"]["address"], end="")
`;
  const address = execFileSync('python3', ['-c', script], {
    encoding: 'utf-8',
    timeout: 10_000,
    env: process.env,
  }).trim();

  return address as Address;
}

/**
 * Create a viem-compatible Account backed by the bagman signing proxy.
 *
 * The returned account can be used with createWalletClient() just like
 * privateKeyToAccount() — the private key never leaves the proxy process.
 *
 * @param keyName - Key name in bagman (e.g., "bot-private-key")
 * @param socketPath - Unix socket path (default: /var/run/bagman/signing.sock or $BAGMAN_SOCKET_PATH)
 */
export function createProxyAccount(
  keyName: string,
  socketPath?: string,
): LocalAccount {
  const sock = socketPath ?? process.env.BAGMAN_SOCKET_PATH ?? DEFAULT_SOCKET_PATH;

  // Sanitize key name
  const safeKey = keyName.replace(/[^a-zA-Z0-9_-]/g, '');
  if (safeKey !== keyName) {
    throw new Error('Invalid key name: only alphanumeric, hyphens, and underscores allowed');
  }

  // Get address synchronously (needed for account creation)
  const address = getAddressSync(sock, safeKey);

  return toAccount({
    address,

    async signMessage({ message }: { message: SignableMessage }): Promise<Hex> {
      // Convert message to string for transport
      const msgStr = typeof message === 'string'
        ? message
        : 'raw' in message
          ? (message.raw as Buffer).toString('hex')
          : message.toString();

      const result = await proxyRequest(sock, 'sign_typed_data', {
        key_name: safeKey,
        domain: {},
        types: { Message: [{ name: 'content', type: 'string' }] },
        value: { content: msgStr },
        primary_type: 'Message',
      });
      return `0x${result.signature}` as Hex;
    },

    async signTransaction(transaction: TransactionSerializable): Promise<Hex> {
      // Serialize the transaction fields for the proxy
      const tx: Record<string, unknown> = {};
      if (transaction.to) tx.to = transaction.to;
      if (transaction.value !== undefined) tx.value = `0x${transaction.value.toString(16)}`;
      if (transaction.data) tx.data = transaction.data;
      if (transaction.nonce !== undefined) tx.nonce = `0x${transaction.nonce.toString(16)}`;
      if (transaction.gas) tx.gas = `0x${transaction.gas.toString(16)}`;
      if (transaction.chainId) tx.chainId = `0x${transaction.chainId.toString(16)}`;

      // EIP-1559 fields
      if ('maxFeePerGas' in transaction && transaction.maxFeePerGas !== undefined) {
        tx.maxFeePerGas = `0x${transaction.maxFeePerGas.toString(16)}`;
        tx.type = '0x2';
      }
      if ('maxPriorityFeePerGas' in transaction && transaction.maxPriorityFeePerGas !== undefined) {
        tx.maxPriorityFeePerGas = `0x${transaction.maxPriorityFeePerGas.toString(16)}`;
      }

      // Legacy gas price
      if ('gasPrice' in transaction && transaction.gasPrice !== undefined) {
        tx.gasPrice = `0x${transaction.gasPrice.toString(16)}`;
        tx.type = tx.type ?? '0x0';
      }

      const result = await proxyRequest(sock, 'sign_transaction', {
        tx,
        key_name: safeKey,
      });

      return `0x${result.raw_tx}` as Hex;
    },

    async signTypedData(typedData: TypedDataDefinition): Promise<Hex> {
      const result = await proxyRequest(sock, 'sign_typed_data', {
        key_name: safeKey,
        domain: typedData.domain ?? {},
        types: typedData.types ?? {},
        value: typedData.message ?? {},
        primary_type: typedData.primaryType ?? '',
      });
      return `0x${result.signature}` as Hex;
    },
  }) as LocalAccount;
}
