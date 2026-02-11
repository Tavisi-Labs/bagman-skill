"""
Signing Client — connects to the bagman signing proxy over Unix socket.

Drop-in replacement for eth_account's Account.sign_transaction(). The
SigningClient.sign_transaction() method returns a SignedTransactionResult
with a .raw_transaction attribute, matching eth_account's interface so
w3.eth.send_raw_transaction(signed.raw_transaction) works unchanged.

Usage:
    from bagman.signing_client import SigningClient

    signer = SigningClient("polyclaw-private-key")
    print(signer.address)

    signed = signer.sign_transaction({"to": "0x...", "value": 0, ...})
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
"""

import json
import os
import socket
import uuid
from dataclasses import dataclass
from typing import Optional

DEFAULT_SOCKET_PATH = "/var/run/bagman/signing.sock"
TIMEOUT = 10  # seconds


@dataclass
class SignedTransactionResult:
    """Mimics eth_account's SignedTransaction — has .raw_transaction for web3 compatibility."""
    raw_transaction: bytes
    hash: bytes = b""
    r: int = 0
    s: int = 0
    v: int = 0


class SigningClientError(Exception):
    """Error from the signing proxy."""
    def __init__(self, code: int, message: str):
        self.code = code
        super().__init__(f"SigningProxy error {code}: {message}")


class SigningClient:
    """Drop-in replacement for eth_account signing via Unix socket proxy."""

    def __init__(self, key_name: str, socket_path: Optional[str] = None):
        self.key_name = key_name
        self.socket_path = socket_path or os.environ.get("BAGMAN_SOCKET_PATH", DEFAULT_SOCKET_PATH)
        self._address: Optional[str] = None

    @property
    def address(self) -> str:
        """Get checksummed address from proxy (cached after first call)."""
        if self._address is None:
            result = self._request("get_address", {"key_name": self.key_name})
            self._address = result["address"]
        return self._address

    def sign_transaction(self, tx: dict) -> SignedTransactionResult:
        """
        Sign a transaction via the proxy.

        Args:
            tx: Transaction dict (same format as eth_account expects).
                Integer fields can be Python ints — they'll be JSON-serialized as strings.

        Returns:
            SignedTransactionResult with .raw_transaction bytes.
        """
        # Serialize int/bigint fields as hex strings for JSON transport
        tx_serialized = self._serialize_tx(tx)

        result = self._request("sign_transaction", {
            "tx": tx_serialized,
            "key_name": self.key_name,
        })

        raw_hex = result["raw_tx"]
        return SignedTransactionResult(
            raw_transaction=bytes.fromhex(raw_hex),
            hash=bytes.fromhex(result.get("hash", "")),
            r=int(result.get("r", "0x0"), 16),
            s=int(result.get("s", "0x0"), 16),
            v=result.get("v", 0),
        )

    def sign_typed_data(self, domain: dict, types: dict, value: dict,
                        primary_type: str = "") -> bytes:
        """
        Sign EIP-712 typed data via the proxy.

        Returns:
            Signature bytes.
        """
        result = self._request("sign_typed_data", {
            "key_name": self.key_name,
            "domain": domain,
            "types": types,
            "value": value,
            "primary_type": primary_type,
        })
        return bytes.fromhex(result["signature"])

    def health(self) -> dict:
        """Check proxy health."""
        return self._request("health", {})

    def _request(self, method: str, params: dict) -> dict:
        """Send a JSON-line request over Unix socket, return parsed result."""
        req = json.dumps({
            "id": str(uuid.uuid4()),
            "method": method,
            "params": params,
        }) + "\n"

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        try:
            sock.connect(self.socket_path)
            sock.sendall(req.encode("utf-8"))

            # Read response (newline-terminated JSON)
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"\n" in data:
                    break

            if not data:
                raise SigningClientError(-99, "Empty response from proxy")

            resp = json.loads(data.decode("utf-8").strip())

            if "error" in resp:
                err = resp["error"]
                raise SigningClientError(err.get("code", -1), err.get("message", "Unknown error"))

            return resp.get("result", {})
        finally:
            sock.close()

    @staticmethod
    def _serialize_tx(tx: dict) -> dict:
        """Convert Python int fields to hex strings for JSON transport."""
        int_fields = {"nonce", "gas", "gasPrice", "value", "chainId",
                      "maxFeePerGas", "maxPriorityFeePerGas", "type"}
        serialized = {}
        for k, v in tx.items():
            if k in int_fields and isinstance(v, int):
                serialized[k] = hex(v)
            else:
                serialized[k] = v
        return serialized
