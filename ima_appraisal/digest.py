"""Digest helpers backed by the standard library only."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def content_digest(content: bytes) -> str:
    return sha256_hex(content)


def link_hash(previous_anchor: str, payload: str) -> str:
    """Append a payload to a tamper-evident hash chain."""
    return sha256_hex(previous_anchor.encode("ascii") + b"|" + payload.encode("utf-8"))


def sign(secret: str, payload: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(secret: str, payload: str, signature: str) -> bool:
    return hmac.compare_digest(sign(secret, payload), signature)
