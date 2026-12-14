"""Canonical JSON, local HMAC configuration and authorization replay-cache utilities.

CallerContext verification lives in a2a_secure_passport_v1; authorization
artifacts live in extended_secure_passport.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any

import rfc8785

# Import configuration before reading the key so the project-local .env is loaded.
from common import config as _config


def _load_hmac_secret() -> bytes:
    value = os.getenv("A2A_HMAC_SECRET", "")
    try:
        key = bytes.fromhex(value)
    except ValueError as error:
        raise ValueError("A2A_HMAC_SECRET must contain 64 hexadecimal characters") from error
    if len(value) != 64 or len(key) != 32:
        raise ValueError(
            "Configure A2A_HMAC_SECRET with 64 hexadecimal characters. "
            "Run python -m scripts.generate_demo_secret first."
        )
    return key


SHARED_HMAC_KEY = _load_hmac_secret()


def normalize_a2a_json(value: Any) -> Any:
    """
    Normalize values received through protobuf Struct.

    protobuf Struct represents JSON numbers as doubles. Values such as 120
    can therefore arrive as 120.0. Converting integral floats back to int
    keeps the application representation stable before RFC 8785
    canonicalization.

    This helper does not reorder arrays and does not alter non-integral
    numbers.
    """
    if isinstance(value, dict):
        return {
            str(key): normalize_a2a_json(item)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [normalize_a2a_json(item) for item in value]

    if isinstance(value, float) and value.is_integer():
        return int(value)

    return value


def canonicalize_json(value: Any) -> bytes:
    """
    Return RFC 8785 JSON Canonicalization Scheme output as UTF-8 bytes.

    RFC 8785 recursively sorts object properties and preserves array order.
    """
    normalized = normalize_a2a_json(value)
    return rfc8785.dumps(normalized)


def canonical_json(value: Any) -> str:
    """Human-readable UTF-8 form of the RFC 8785 canonical bytes."""
    return canonicalize_json(value).decode("utf-8")


def sha256_json(value: Any) -> str:
    """Return lowercase hexadecimal SHA-256 over RFC 8785 bytes."""
    return hashlib.sha256(canonicalize_json(value)).hexdigest()


@dataclass
class InMemoryReplayCache:
    """
    Process-local cache for consumed authorization-artifact nonces.

    It is suitable for controlled experiments only. It is not distributed
    and is cleared when the process restarts.
    """

    consumed_nonces: set[str] = field(default_factory=set)

    def contains(self, nonce: str) -> bool:
        return nonce in self.consumed_nonces

    def consume(self, nonce: str) -> bool:
        if nonce in self.consumed_nonces:
            return False
        self.consumed_nonces.add(nonce)
        return True

    def clear(self) -> None:
        self.consumed_nonces.clear()
