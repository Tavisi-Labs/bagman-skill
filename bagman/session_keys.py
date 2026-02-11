"""
Bagman Session Keys (ERC-4337)

Python implementation for creating and managing bounded session keys
for AI agents using smart accounts.

Requires: web3.py, eth-account
"""

from typing import List, Optional
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import json


class Condition(Enum):
    EQUAL = "eq"
    LESS_THAN = "lt"
    GREATER_THAN = "gt"
    LESS_OR_EQUAL = "lte"
    GREATER_OR_EQUAL = "gte"


@dataclass
class ParameterRule:
    """Rule for validating call parameters."""
    offset: int
    condition: Condition
    value: int

    def to_dict(self) -> dict:
        return {
            "offset": self.offset,
            "condition": self.condition.value,
            "value": str(self.value),
        }


@dataclass
class Permission:
    """Permission for a specific contract/method."""
    target: str
    method: str
    value_limit: int = 0
    rules: List[ParameterRule] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "method": self.method,
            "valueLimit": str(self.value_limit),
            "rules": [r.to_dict() for r in self.rules],
        }


@dataclass
class SpendingLimit:
    """Spending limit for a token over a time period."""
    token: str
    limit: int
    period: int

    def to_dict(self) -> dict:
        return {
            "token": self.token,
            "limit": str(self.limit),
            "period": self.period,
        }


@dataclass
class SessionKeyConfig:
    """Configuration for a bounded session key."""
    valid_until: int
    valid_after: int = 0
    permissions: List[Permission] = field(default_factory=list)
    spending_limits: List[SpendingLimit] = field(default_factory=list)

    name: Optional[str] = None
    agent_id: Optional[str] = None
    operator: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "validUntil": self.valid_until,
            "validAfter": self.valid_after,
            "permissions": [p.to_dict() for p in self.permissions],
            "spendingLimits": [s.to_dict() for s in self.spending_limits],
            "metadata": {
                "name": self.name,
                "agentId": self.agent_id,
                "operator": self.operator,
            }
        }

    def is_valid(self) -> bool:
        """Check if session key is currently valid."""
        now = int(datetime.now().timestamp())
        return self.valid_after <= now < self.valid_until


class SessionKeyManager:
    """
    Manage session keys for AI agents.

    This is a high-level interface. Actual key creation requires
    integration with a specific smart account implementation
    (e.g., Safe, Kernel, Biconomy).
    """

    USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
    USDT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
    WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"

    @classmethod
    def create_trading_session(
        cls,
        agent_name: str,
        operator_address: str,
        duration_hours: int = 24,
        max_trade_usdc: int = 1000,
        daily_limit_usdc: int = 5000,
        allowed_dex: str = None,
    ) -> SessionKeyConfig:
        """Create a session key config for a trading agent."""
        now = int(datetime.now().timestamp())
        max_trade_raw = max_trade_usdc * 10**6
        daily_limit_raw = daily_limit_usdc * 10**6

        permissions = [
            Permission(
                target=cls.USDC,
                method="transfer",
                rules=[
                    ParameterRule(offset=36, condition=Condition.LESS_THAN, value=max_trade_raw)
                ]
            ),
            Permission(
                target=cls.USDC,
                method="approve",
                rules=[
                    ParameterRule(offset=36, condition=Condition.LESS_OR_EQUAL, value=max_trade_raw)
                ]
            ),
        ]

        if allowed_dex:
            permissions.append(
                Permission(
                    target=allowed_dex,
                    method="swap",
                    value_limit=int(0.1 * 10**18),
                )
            )

        spending_limits = [
            SpendingLimit(
                token=cls.USDC,
                limit=daily_limit_raw,
                period=86400,
            )
        ]

        return SessionKeyConfig(
            valid_until=now + (duration_hours * 3600),
            valid_after=now,
            permissions=permissions,
            spending_limits=spending_limits,
            name=f"{agent_name}-trading-session",
            agent_id=agent_name,
            operator=operator_address,
        )

    @classmethod
    def validate_operation(
        cls,
        config: SessionKeyConfig,
        target: str,
        method: str,
        value: int = 0,
        calldata: bytes = b'',
    ) -> tuple:
        """Validate if an operation is allowed by the session key config."""
        if not config.is_valid():
            return False, "Session key expired or not yet valid"

        matching_permission = None
        for perm in config.permissions:
            if perm.target.lower() == target.lower():
                if perm.method == method or perm.method == "*":
                    matching_permission = perm
                    break

        if not matching_permission:
            return False, f"No permission for {target}.{method}"

        if value > matching_permission.value_limit:
            return False, f"Value {value} exceeds limit {matching_permission.value_limit}"

        for rule in matching_permission.rules:
            if len(calldata) > rule.offset + 32:
                param_value = int.from_bytes(calldata[rule.offset:rule.offset+32], 'big')

                if rule.condition == Condition.LESS_THAN and not (param_value < rule.value):
                    return False, f"Parameter at offset {rule.offset} fails LT check"
                elif rule.condition == Condition.LESS_OR_EQUAL and not (param_value <= rule.value):
                    return False, f"Parameter at offset {rule.offset} fails LTE check"
                elif rule.condition == Condition.GREATER_THAN and not (param_value > rule.value):
                    return False, f"Parameter at offset {rule.offset} fails GT check"
                elif rule.condition == Condition.EQUAL and not (param_value == rule.value):
                    return False, f"Parameter at offset {rule.offset} fails EQ check"

        return True, "OK"

    @classmethod
    def export_for_1password(cls, config: SessionKeyConfig, session_key_hex: str) -> dict:
        """Export session key config for storage in 1Password."""
        return {
            "title": config.name,
            "category": "API_CREDENTIAL",
            "fields": [
                {"label": "session-key", "type": "concealed", "value": session_key_hex},
                {"label": "valid-until", "value": datetime.fromtimestamp(config.valid_until).isoformat()},
                {"label": "valid-after", "value": datetime.fromtimestamp(config.valid_after).isoformat()},
                {"label": "agent-id", "value": config.agent_id or ""},
                {"label": "operator", "value": config.operator or ""},
                {"label": "permissions", "value": json.dumps([p.to_dict() for p in config.permissions])},
                {"label": "spending-limits", "value": json.dumps([s.to_dict() for s in config.spending_limits])},
            ]
        }
