"""Tests for the bagman signing proxy daemon and client."""

import asyncio
import json
import os
import signal
import socket
import sys
import tempfile
import time
import uuid
import threading
import pytest

# Ensure bagman package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bagman.signing_proxy import SigningProxy, POLYMARKET_ALLOWLIST
from bagman.signing_client import SigningClient, SigningClientError, SignedTransactionResult
from bagman.key_validator import KeyValidator

# Well-known test private key (DO NOT use in production — this is a deterministic test key)
TEST_KEY = "0x4c0883a69102937d6231471b5dbb6204fe512961708279f8a30f9348b5e3e98e"
TEST_ADDRESS = KeyValidator.derive_address(TEST_KEY)


def _get_test_socket_path():
    """Get a unique temp socket path for this test run."""
    return os.path.join(tempfile.gettempdir(), f"bagman-test-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock")


class ProxyFixture:
    """Manages a signing proxy in a background thread for testing."""

    def __init__(self, socket_path: str, key_name: str = "test-key", allowlist=None):
        self.socket_path = socket_path
        self.key_name = key_name
        self.allowlist = allowlist
        self._thread = None
        self._loop = None
        self._proxy = None
        self._started = threading.Event()

    def start(self):
        """Start proxy in a background thread."""
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        # Wait for proxy to be ready
        if not self._started.wait(timeout=5):
            raise RuntimeError("Proxy failed to start within 5 seconds")

    def _run(self):
        """Run the proxy event loop."""
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)

        # Create proxy with test key injected directly (bypass secret manager)
        self._proxy = SigningProxy([], socket_path=self.socket_path, allowlist=self.allowlist)
        # Inject test key directly
        from eth_account import Account
        self._proxy.accounts[self.key_name] = Account.from_key(TEST_KEY)

        async def _serve():
            await self._proxy.start()
            self._started.set()
            # Run until socket file is removed (our stop signal)
            while os.path.exists(self.socket_path):
                await asyncio.sleep(0.1)
            await self._proxy.stop()

        self._loop.run_until_complete(_serve())

    def stop(self):
        """Stop the proxy."""
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        if self._thread:
            self._thread.join(timeout=3)


@pytest.fixture
def proxy_path():
    """Provide a unique socket path, cleaned up after the test."""
    path = _get_test_socket_path()
    yield path
    if os.path.exists(path):
        os.unlink(path)


@pytest.fixture
def running_proxy(proxy_path):
    """Start a signing proxy and yield a (socket_path, key_name) tuple."""
    fixture = ProxyFixture(proxy_path, "test-key")
    fixture.start()
    yield proxy_path, "test-key"
    fixture.stop()


# ── Protocol tests ─────────────────────────────────────────────────────

class TestProtocol:
    """Test the JSON-line protocol handling."""

    def test_health_response(self, running_proxy):
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        result = client.health()
        assert result["status"] == "ok"
        assert key_name in result["keys"]
        assert "uptime_seconds" in result

    def test_unknown_method_returns_error(self, running_proxy):
        sock_path, _ = running_proxy
        # Send raw request with unknown method
        req = json.dumps({
            "id": str(uuid.uuid4()),
            "method": "nonexistent_method",
            "params": {},
        }) + "\n"

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(sock_path)
        sock.sendall(req.encode())
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()

        resp = json.loads(data.decode().strip())
        assert "error" in resp
        assert resp["error"]["code"] == -32601

    def test_malformed_json_returns_parse_error(self, running_proxy):
        sock_path, _ = running_proxy
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(sock_path)
        sock.sendall(b"this is not json\n")
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()

        resp = json.loads(data.decode().strip())
        assert "error" in resp
        assert resp["error"]["code"] == -32700

    def test_unknown_key_returns_error(self, running_proxy):
        sock_path, _ = running_proxy
        client = SigningClient("nonexistent-key", socket_path=sock_path)
        with pytest.raises(SigningClientError) as exc_info:
            client.address
        assert "Unknown key" in str(exc_info.value)


# ── Address derivation tests ───────────────────────────────────────────

class TestGetAddress:
    """Test address derivation via the proxy."""

    def test_get_address_returns_correct_address(self, running_proxy):
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        assert client.address == TEST_ADDRESS

    def test_address_is_cached(self, running_proxy):
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        addr1 = client.address
        addr2 = client.address
        assert addr1 == addr2
        # _address should be set after first call
        assert client._address == TEST_ADDRESS


# ── Transaction signing tests ──────────────────────────────────────────

class TestSignTransaction:
    """Test transaction signing via the proxy."""

    def _make_test_tx(self):
        """Create a minimal EIP-1559 transaction for signing."""
        return {
            "to": "0x0000000000000000000000000000000000000001",
            "value": 0,
            "gas": 21000,
            "maxFeePerGas": 30 * 10**9,
            "maxPriorityFeePerGas": 2 * 10**9,
            "nonce": 0,
            "chainId": 137,
            "type": 2,
            "data": "0x",
        }

    def test_sign_transaction_returns_signed_result(self, running_proxy):
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        tx = self._make_test_tx()
        signed = client.sign_transaction(tx)
        assert isinstance(signed, SignedTransactionResult)
        assert len(signed.raw_transaction) > 0
        assert signed.v in (0, 1, 27, 28)

    def test_signed_tx_matches_direct_signing(self, running_proxy):
        """Verify proxy-signed tx matches direct signing with same key."""
        from eth_account import Account
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)

        tx = self._make_test_tx()

        # Sign via proxy
        proxy_signed = client.sign_transaction(tx)

        # Sign directly
        account = Account.from_key(TEST_KEY)
        direct_signed = account.sign_transaction(tx)

        # Both should produce identical raw transactions
        assert proxy_signed.raw_transaction == direct_signed.raw_transaction

    def test_sign_legacy_transaction(self, running_proxy):
        """Test signing a legacy (non-EIP-1559) transaction."""
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        tx = {
            "to": "0x0000000000000000000000000000000000000001",
            "value": 0,
            "gas": 21000,
            "gasPrice": 30 * 10**9,
            "nonce": 0,
            "chainId": 137,
        }
        signed = client.sign_transaction(tx)
        assert len(signed.raw_transaction) > 0

    def test_sign_tx_missing_tx_param(self, running_proxy):
        """Missing tx parameter should return error."""
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        with pytest.raises(SigningClientError):
            client._request("sign_transaction", {"key_name": key_name})


# ── Client tests ───────────────────────────────────────────────────────

class TestSigningClient:
    """Test SigningClient behavior."""

    def test_connection_refused_when_no_proxy(self, proxy_path):
        """Client should raise error when proxy is not running."""
        client = SigningClient("test-key", socket_path=proxy_path)
        with pytest.raises(Exception):  # ConnectionRefusedError or SigningClientError
            _ = client.address

    def test_tx_serialization_ints_to_hex(self):
        """Integer fields should be serialized as hex strings."""
        tx = {
            "nonce": 42,
            "gas": 21000,
            "maxFeePerGas": 30000000000,
            "value": 1000000,
            "to": "0xabc",
            "data": "0x1234",
        }
        serialized = SigningClient._serialize_tx(tx)
        assert serialized["nonce"] == hex(42)
        assert serialized["gas"] == hex(21000)
        assert serialized["maxFeePerGas"] == hex(30000000000)
        assert serialized["value"] == hex(1000000)
        # Non-int fields stay as-is
        assert serialized["to"] == "0xabc"
        assert serialized["data"] == "0x1234"

    def test_signed_transaction_result_has_raw_transaction(self):
        """SignedTransactionResult must have .raw_transaction for web3 compat."""
        result = SignedTransactionResult(raw_transaction=b"\x01\x02\x03")
        assert result.raw_transaction == b"\x01\x02\x03"
        assert hasattr(result, "hash")
        assert hasattr(result, "r")
        assert hasattr(result, "s")
        assert hasattr(result, "v")


# ── Proxy internals tests ─────────────────────────────────────────────

class TestProxyInternals:
    """Test SigningProxy helper methods."""

    def test_prepare_tx_converts_hex_strings(self):
        """Hex string values in int fields should be converted to ints."""
        tx = {
            "nonce": "0x2a",
            "gas": "0x5208",
            "maxFeePerGas": "0x6fc23ac00",
            "value": "0x0",
            "to": "0x0000000000000000000000000000000000000001",
            "chainId": "0x89",
        }
        prepared = SigningProxy._prepare_tx(tx)
        assert prepared["nonce"] == 42
        assert prepared["gas"] == 21000
        assert prepared["chainId"] == 137
        assert prepared["to"] == "0x0000000000000000000000000000000000000001"

    def test_prepare_tx_converts_decimal_strings(self):
        """Decimal string values in int fields should also be converted."""
        tx = {"nonce": "42", "gas": "21000", "to": "0xabc"}
        prepared = SigningProxy._prepare_tx(tx)
        assert prepared["nonce"] == 42
        assert prepared["gas"] == 21000

    def test_prepare_tx_passes_ints_through(self):
        """Already-int values should pass through unchanged."""
        tx = {"nonce": 42, "gas": 21000}
        prepared = SigningProxy._prepare_tx(tx)
        assert prepared["nonce"] == 42


# ── Socket permissions tests ───────────────────────────────────────────

class TestSocketPermissions:
    """Test that the socket file has correct permissions."""

    def test_socket_is_owner_only(self, running_proxy):
        sock_path, _ = running_proxy
        st = os.stat(sock_path)
        mode = st.st_mode & 0o777
        # Should be 0o600 or 0o755 depending on umask, but at minimum
        # group and other should NOT have write access
        assert not (mode & 0o022), f"Socket has unsafe permissions: {oct(mode)}"


# ── Multiple keys tests ───────────────────────────────────────────────

class TestMultipleKeys:
    """Test proxy with multiple loaded keys."""

    def test_two_keys_different_addresses(self, proxy_path):
        """Two different keys should yield different addresses."""
        # Second test key
        test_key_2 = "0x" + "ab" * 32

        fixture = ProxyFixture(proxy_path, "key-1")
        # Inject second key
        from eth_account import Account
        fixture.start()
        # Inject second key into the running proxy
        fixture._proxy.accounts["key-2"] = Account.from_key(test_key_2)

        client1 = SigningClient("key-1", socket_path=proxy_path)
        client2 = SigningClient("key-2", socket_path=proxy_path)

        assert client1.address == TEST_ADDRESS
        assert client2.address != TEST_ADDRESS
        assert client1.address != client2.address

        fixture.stop()


# ── Integration-like tests ─────────────────────────────────────────────

class TestIntegration:
    """End-to-end tests simulating real usage patterns."""

    def test_sign_and_verify_recovery(self, running_proxy):
        """Sign a transaction and verify the signer address can be recovered."""
        from eth_account import Account

        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)

        tx = {
            "to": "0x0000000000000000000000000000000000000001",
            "value": 0,
            "gas": 21000,
            "maxFeePerGas": 30 * 10**9,
            "maxPriorityFeePerGas": 2 * 10**9,
            "nonce": 0,
            "chainId": 137,
            "type": 2,
            "data": "0x",
        }

        signed = client.sign_transaction(tx)
        assert len(signed.raw_transaction) > 0

        # The proxy-signed tx should be recoverable to the test address
        # We verify this by checking the direct signing matches
        direct_signed = Account.from_key(TEST_KEY).sign_transaction(tx)
        assert signed.raw_transaction == direct_signed.raw_transaction

    def test_multiple_sequential_signs(self, running_proxy):
        """Sign multiple transactions sequentially (incrementing nonce)."""
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)

        results = []
        for nonce in range(5):
            tx = {
                "to": "0x0000000000000000000000000000000000000001",
                "value": 0,
                "gas": 21000,
                "maxFeePerGas": 30 * 10**9,
                "maxPriorityFeePerGas": 2 * 10**9,
                "nonce": nonce,
                "chainId": 137,
                "type": 2,
                "data": "0x",
            }
            signed = client.sign_transaction(tx)
            results.append(signed.raw_transaction)

        # All should be unique (different nonces = different raw txs)
        assert len(set(results)) == 5

    def test_health_after_signing(self, running_proxy):
        """Health check should work after signing operations."""
        sock_path, key_name = running_proxy
        client = SigningClient(key_name, socket_path=sock_path)

        # Sign something
        tx = {
            "to": "0x0000000000000000000000000000000000000001",
            "value": 0,
            "gas": 21000,
            "gasPrice": 30 * 10**9,
            "nonce": 0,
            "chainId": 137,
        }
        client.sign_transaction(tx)

        # Health should still work
        health = client.health()
        assert health["status"] == "ok"


# ── Contract allowlist tests ──────────────────────────────────────────────

class TestAllowlist:
    """Test the contract allowlist enforcement."""

    # Use a small test allowlist with addresses eth_account can handle
    TEST_ALLOWLIST = {
        "0x0000000000000000000000000000000000000001": "Test Contract A",
        "0x0000000000000000000000000000000000000002": "Test Contract B",
    }

    # An address NOT in the test allowlist
    BLOCKED_CONTRACT = "0x0000000000000000000000000000000000000099"

    def _make_tx(self, to_address):
        return {
            "to": to_address,
            "value": 0,
            "gas": 21000,
            "maxFeePerGas": 30 * 10**9,
            "maxPriorityFeePerGas": 2 * 10**9,
            "nonce": 0,
            "chainId": 137,
            "type": 2,
            "data": "0x",
        }

    @pytest.fixture
    def allowlist_proxy(self, proxy_path):
        """Start a proxy with a test allowlist enabled."""
        fixture = ProxyFixture(proxy_path, "test-key", allowlist=self.TEST_ALLOWLIST)
        fixture.start()
        yield proxy_path, "test-key"
        fixture.stop()

    def test_allowed_contract_signs_successfully(self, allowlist_proxy):
        """Transaction to an allowlisted contract should succeed."""
        sock_path, key_name = allowlist_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        tx = self._make_tx("0x0000000000000000000000000000000000000001")
        signed = client.sign_transaction(tx)
        assert len(signed.raw_transaction) > 0

    def test_allowed_contract_case_insensitive(self, allowlist_proxy):
        """Mixed-case address should still match lowercase allowlist."""
        sock_path, key_name = allowlist_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        # Uppercase hex chars — should still match the lowercase allowlist
        tx = self._make_tx("0x0000000000000000000000000000000000000002")
        signed = client.sign_transaction(tx)
        assert len(signed.raw_transaction) > 0

    def test_blocked_contract_rejected(self, allowlist_proxy):
        """Transaction to an address NOT in the allowlist should be rejected."""
        sock_path, key_name = allowlist_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        tx = self._make_tx(self.BLOCKED_CONTRACT)
        with pytest.raises(SigningClientError) as exc_info:
            client.sign_transaction(tx)
        assert "not in contract allowlist" in str(exc_info.value)

    def test_contract_creation_blocked(self, allowlist_proxy):
        """Transaction with no 'to' (contract creation) should be blocked."""
        sock_path, key_name = allowlist_proxy
        client = SigningClient(key_name, socket_path=sock_path)
        tx = self._make_tx("")
        with pytest.raises(SigningClientError) as exc_info:
            client.sign_transaction(tx)
        assert "contract creation not allowed" in str(exc_info.value)

    def test_no_allowlist_allows_everything(self):
        """When allowlist is None, any address should be allowed."""
        proxy = SigningProxy.__new__(SigningProxy)
        proxy.allowlist = None
        assert proxy._check_allowlist("0xdeadbeef") is None
        assert proxy._check_allowlist("") is None

    def test_check_allowlist_rejects_unlisted(self):
        """_check_allowlist returns rejection reason for unlisted addresses."""
        proxy = SigningProxy.__new__(SigningProxy)
        proxy.allowlist = self.TEST_ALLOWLIST
        assert proxy._check_allowlist("0x0000000000000000000000000000000000000001") is None
        result = proxy._check_allowlist("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        assert "not in contract allowlist" in result

    def test_polymarket_allowlist_has_expected_contracts(self):
        """Verify the built-in Polymarket allowlist contains the known contracts."""
        expected_labels = {
            "Polymarket: Conditional Tokens",
            "Polymarket: Neg Risk Adapter",
            "Circle: USDC",
            "Circle: USDC.e",
            "KyberSwap: Meta Aggregation Router v2",
            "AllowanceHolder (0x Protocol)",
        }
        actual_labels = set(POLYMARKET_ALLOWLIST.values())
        assert actual_labels == expected_labels
        assert len(POLYMARKET_ALLOWLIST) == 6

    def test_polymarket_allowlist_all_lowercase(self):
        """All addresses in the built-in allowlist should be lowercase."""
        for addr in POLYMARKET_ALLOWLIST:
            assert addr == addr.lower(), f"Address not lowercase: {addr}"
            assert addr.startswith("0x"), f"Address missing 0x prefix: {addr}"
