"""
Signing Proxy Daemon — isolates private key material in a single process.

Skills connect via Unix domain socket and request signing operations
without ever seeing the raw key. JSON-line protocol (newline-delimited JSON).

Usage:
    python3 -m bagman.signing_proxy --keys polyclaw-private-key,bot-private-key
    BAGMAN_SOCKET_PATH=/tmp/test.sock python3 -m bagman.signing_proxy --keys test-key
"""

import argparse
import asyncio
import json
import logging
import os
import signal
import socket
import stat
import sys
import time
import uuid
from typing import Dict, Optional

from eth_account import Account
from eth_account.signers.local import LocalAccount
from eth_utils import to_checksum_address

# Ensure bagman package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from bagman.secret_manager import get_secret
from bagman.key_validator import KeyValidator

logger = logging.getLogger("bagman.signing_proxy")

DEFAULT_SOCKET_PATH = "/var/run/bagman/signing.sock"
MAX_REQUEST_SIZE = 1024 * 64  # 64 KB max request

# ── Contract allowlists ──────────────────────────────────────────────────
# All addresses stored lowercase for case-insensitive comparison.

# Polymarket on Polygon (chain 137)
# Source: Polymarket trading contracts on Polygon (chain 137)
POLYMARKET_ALLOWLIST: Dict[str, str] = {
    "0x4d97dcd97ec945f40cf65f87097ace5ea0476045": "Polymarket: Conditional Tokens",
    "0xd91e80cf2e7be2e162c6513ced06f1dd0da35296": "Polymarket: Neg Risk Adapter",
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": "Circle: USDC",
    "0x2791bca1f2de4661ed88a30c99a7a9449aa84174": "Circle: USDC.e",
    "0x6131b5fae19ea4f9d964eac0408e4408b66337b5": "KyberSwap: Meta Aggregation Router v2",
    "0x0000000000001ff3684f28c67538d4d072c22734": "AllowanceHolder (0x Protocol)",
}

BUILTIN_ALLOWLISTS: Dict[str, Dict[str, str]] = {
    "polymarket": POLYMARKET_ALLOWLIST,
}


class SigningProxy:
    """Asyncio Unix socket server that holds keys and signs on behalf of clients."""

    def __init__(self, key_names: list, socket_path: Optional[str] = None,
                 allowlist: Optional[Dict[str, str]] = None):
        self.socket_path = socket_path or os.environ.get("BAGMAN_SOCKET_PATH", DEFAULT_SOCKET_PATH)
        self.accounts: Dict[str, LocalAccount] = {}
        self.allowlist: Optional[Dict[str, str]] = allowlist  # None = no restriction
        self.start_time = time.time()
        self._server: Optional[asyncio.AbstractServer] = None
        self._load_keys(key_names)

    def _load_keys(self, key_names: list) -> None:
        """Load private keys from bagman secret manager."""
        for name in key_names:
            try:
                raw_key = get_secret(name)
                valid, reason = KeyValidator.validate_eth_key(raw_key)
                if not valid:
                    logger.error("Key '%s' failed validation: %s", name, reason)
                    continue
                normalized = KeyValidator.normalize_key(raw_key)
                self.accounts[name] = Account.from_key(normalized)
                logger.info("Loaded key '%s' → %s", name, self.accounts[name].address)
            except Exception as e:
                logger.error("Failed to load key '%s': %s", name, type(e).__name__)

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Handle a single client connection (one request-response per line)."""
        peer = writer.get_extra_info("peername") or "unix-client"
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                if len(line) > MAX_REQUEST_SIZE:
                    await self._write_error(writer, None, -32600, "Request too large")
                    continue
                try:
                    request = json.loads(line.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    await self._write_error(writer, None, -32700, "Parse error")
                    continue

                req_id = request.get("id")
                method = request.get("method", "")
                params = request.get("params", {})

                if method == "sign_transaction":
                    await self._handle_sign_transaction(writer, req_id, params)
                elif method == "sign_typed_data":
                    await self._handle_sign_typed_data(writer, req_id, params)
                elif method == "get_address":
                    await self._handle_get_address(writer, req_id, params)
                elif method == "health":
                    await self._handle_health(writer, req_id)
                else:
                    await self._write_error(writer, req_id, -32601, f"Unknown method: {method}")
        except asyncio.IncompleteReadError:
            pass
        except ConnectionResetError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _check_allowlist(self, to_address: str) -> Optional[str]:
        """Check if a destination address is in the allowlist.

        Returns None if allowed, or a rejection reason string if blocked.
        """
        if self.allowlist is None:
            return None  # No allowlist = allow everything

        if not to_address:
            return "Transaction has no 'to' address (contract creation not allowed)"

        normalized = to_address.lower()
        if normalized in self.allowlist:
            return None  # Allowed

        return f"Destination {to_address} not in contract allowlist"

    async def _handle_sign_transaction(self, writer, req_id, params: dict) -> None:
        """Sign an Ethereum transaction."""
        key_name = params.get("key_name", "")
        tx = params.get("tx")

        if key_name not in self.accounts:
            await self._write_error(writer, req_id, -1, f"Unknown key: {key_name}")
            return

        if not tx or not isinstance(tx, dict):
            await self._write_error(writer, req_id, -2, "Missing or invalid 'tx' parameter")
            return

        # Enforce contract allowlist
        to_address = tx.get("to", "")
        rejection = self._check_allowlist(to_address)
        if rejection:
            logger.warning("BLOCKED sign_transaction: key=%s %s", key_name, rejection)
            await self._write_error(writer, req_id, -5, rejection)
            return

        account = self.accounts[key_name]

        # Convert string values to int where needed (JSON doesn't have bigint)
        tx_prepared = self._prepare_tx(tx)

        # eth_account expects checksummed 'to' when provided
        if tx_prepared.get("to"):
            try:
                tx_prepared["to"] = to_checksum_address(tx_prepared["to"])
            except Exception:
                await self._write_error(writer, req_id, -2, "Invalid 'to' address")
                return

        try:
            signed = account.sign_transaction(tx_prepared)
            raw_hex = signed.raw_transaction.hex()

            to_addr = tx.get("to", "unknown")
            logger.info("sign_transaction: key=%s to=%s", key_name, to_addr)

            await self._write_result(writer, req_id, {
                "raw_tx": raw_hex,
                "hash": signed.hash.hex(),
                "r": hex(signed.r),
                "s": hex(signed.s),
                "v": signed.v,
            })
        except Exception as e:
            await self._write_error(writer, req_id, -3, f"Signing failed: {type(e).__name__}")

    async def _handle_sign_typed_data(self, writer, req_id, params: dict) -> None:
        """Sign EIP-712 typed data."""
        key_name = params.get("key_name", "")

        if key_name not in self.accounts:
            await self._write_error(writer, req_id, -1, f"Unknown key: {key_name}")
            return

        domain = params.get("domain")
        types = params.get("types")
        value = params.get("value")
        primary_type = params.get("primary_type", "")

        if not all([domain, types, value]):
            await self._write_error(writer, req_id, -2, "Missing domain, types, or value")
            return

        account = self.accounts[key_name]

        try:
            from eth_account.messages import encode_typed_data
            signable = encode_typed_data(
                primary_type=primary_type,
                domain_data=domain,
                types=types,
                message_data=value,
            )
            signed = account.sign_message(signable)

            logger.info("sign_typed_data: key=%s primary_type=%s", key_name, primary_type)

            await self._write_result(writer, req_id, {
                "signature": signed.signature.hex(),
                "r": hex(signed.r),
                "s": hex(signed.s),
                "v": signed.v,
            })
        except ImportError:
            await self._write_error(writer, req_id, -4, "eth_account.messages.encode_typed_data not available")
        except Exception as e:
            await self._write_error(writer, req_id, -3, f"Typed data signing failed: {type(e).__name__}")

    async def _handle_get_address(self, writer, req_id, params: dict) -> None:
        """Return the address for a key name."""
        key_name = params.get("key_name", "")

        if key_name not in self.accounts:
            await self._write_error(writer, req_id, -1, f"Unknown key: {key_name}")
            return

        address = self.accounts[key_name].address
        logger.info("get_address: key=%s → %s", key_name, address)

        await self._write_result(writer, req_id, {"address": address})

    async def _handle_health(self, writer, req_id) -> None:
        """Return health status."""
        uptime = time.time() - self.start_time
        await self._write_result(writer, req_id, {
            "status": "ok",
            "keys": list(self.accounts.keys()),
            "uptime_seconds": round(uptime, 1),
        })

    @staticmethod
    def _prepare_tx(tx: dict) -> dict:
        """Convert JSON-safe tx fields to proper Python types for eth_account."""
        prepared = {}
        int_fields = {"nonce", "gas", "gasPrice", "value", "chainId",
                      "maxFeePerGas", "maxPriorityFeePerGas", "type"}
        for k, v in tx.items():
            if k in int_fields and isinstance(v, str):
                prepared[k] = int(v, 16) if v.startswith("0x") else int(v)
            else:
                prepared[k] = v
        return prepared

    @staticmethod
    async def _write_result(writer, req_id, result: dict) -> None:
        """Write a success response."""
        resp = json.dumps({"id": req_id, "result": result}) + "\n"
        writer.write(resp.encode("utf-8"))
        await writer.drain()

    @staticmethod
    async def _write_error(writer, req_id, code: int, message: str) -> None:
        """Write an error response."""
        resp = json.dumps({"id": req_id, "error": {"code": code, "message": message}}) + "\n"
        writer.write(resp.encode("utf-8"))
        await writer.drain()

    async def start(self) -> None:
        """Start the Unix socket server."""
        # Ensure parent directory exists
        socket_dir = os.path.dirname(self.socket_path)
        if socket_dir:
            os.makedirs(socket_dir, exist_ok=True)

        # Remove stale socket file
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)

        self._server = await asyncio.start_unix_server(
            self.handle_client,
            path=self.socket_path,
        )

        # Set socket permissions to owner-only
        os.chmod(self.socket_path, stat.S_IRUSR | stat.S_IWUSR)  # 0o600

        if self.allowlist is not None:
            logger.info(
                "Signing proxy listening on %s (keys: %s, allowlist: %d contracts)",
                self.socket_path,
                ", ".join(self.accounts.keys()),
                len(self.allowlist),
            )
            for addr, label in sorted(self.allowlist.items()):
                logger.info("  allowlist: %s (%s)", addr, label)
        else:
            logger.info(
                "Signing proxy listening on %s (keys: %s, allowlist: disabled)",
                self.socket_path,
                ", ".join(self.accounts.keys()),
            )

    async def stop(self) -> None:
        """Stop the server and clean up."""
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        logger.info("Signing proxy stopped")

    async def run_forever(self) -> None:
        """Run until SIGTERM/SIGINT."""
        await self.start()

        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()

        def _signal_handler():
            stop_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, _signal_handler)

        await stop_event.wait()
        await self.stop()


def _load_allowlist(spec: Optional[str]) -> Optional[Dict[str, str]]:
    """Load an allowlist from a builtin name or JSON file path. Returns None to disable."""
    if spec is None or spec == "none":
        return None

    if spec in BUILTIN_ALLOWLISTS:
        return BUILTIN_ALLOWLISTS[spec]

    # Treat as path to JSON file: {"0xaddr": "label", ...}
    try:
        with open(spec, "r") as f:
            data = json.load(f)
        # Normalize all keys to lowercase
        return {k.lower(): v for k, v in data.items()}
    except (IOError, json.JSONDecodeError) as e:
        logger.error("Failed to load allowlist from %s: %s", spec, e)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Bagman Signing Proxy Daemon")
    parser.add_argument(
        "--keys", required=True,
        help="Comma-separated key names to load from bagman secret manager",
    )
    parser.add_argument(
        "--allowlist", default="polymarket",
        help="Contract allowlist: 'polymarket' (built-in), 'none' (disabled), "
             "or path to JSON file (default: polymarket)",
    )
    parser.add_argument(
        "--socket", default=None,
        help=f"Socket path (default: $BAGMAN_SOCKET_PATH or {DEFAULT_SOCKET_PATH})",
    )
    parser.add_argument(
        "--log-level", default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    key_names = [k.strip() for k in args.keys.split(",") if k.strip()]
    if not key_names:
        logger.error("No key names provided")
        sys.exit(1)

    allowlist = _load_allowlist(args.allowlist)

    proxy = SigningProxy(key_names, socket_path=args.socket, allowlist=allowlist)

    if not proxy.accounts:
        logger.error("No keys loaded — cannot start")
        sys.exit(1)

    asyncio.run(proxy.run_forever())


if __name__ == "__main__":
    main()
