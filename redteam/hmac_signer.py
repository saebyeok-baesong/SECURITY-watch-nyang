"""WatchNyang v3 S2S HMAC-SHA256 request signer (docs_v3/specs/01-unified-api-security-spec.md)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any


def build_signature(secret: str, timestamp: str, method: str, path: str, body: bytes) -> str:
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{timestamp}.{method.upper()}.{path}.{body_hash}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def build_s2s_headers(
    *,
    key_id: str,
    secret: str,
    service_id: str,
    method: str,
    path: str,
    body_bytes: bytes,
    timestamp_offset_sec: int = 0,
    tamper_signature: bool = False,
    idempotency_key: str | None = None,
) -> dict[str, str]:
    ts = str(int(time.time()) + timestamp_offset_sec)
    sig = build_signature(secret, ts, method, path, body_bytes)
    if tamper_signature:
        # Flip the last hex character of the signature
        last_ch = "0" if sig[-1] != "0" else "1"
        sig = sig[:-1] + last_ch

    return {
        "Content-Type": "application/json",
        "X-WN-Key-Id": key_id,
        "X-WN-Service-Id": service_id,
        "X-WN-Timestamp": ts,
        "X-WN-Signature": sig,
        "Idempotency-Key": idempotency_key or str(uuid.uuid4()),
    }


def make_v3_security_event(
    *,
    service_id: str = "maemusae",
    event_name: str = "llm.injection_detected",
    rule_id: str | None = "LLM-02",
    severity: str | None = "P3",
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event_id = str(uuid.uuid4())
    meta: dict[str, Any] = {"matched_pattern": "REDTEAM_PROBE"}
    if extra_meta:
        meta.update(extra_meta)
    return {
        "schema_version": "3.0",
        "event_id": event_id,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        "service_id": service_id,
        "ingest_source": "live_service",
        "environment": "staging",
        "category": "llm",
        "event_name": event_name,
        "level": "WARN",
        "outcome": "blocked",
        "policy_action": "Block",
        "request_id": event_id,
        "actor": {"ref": "usr_tok_redteam_probe_0001", "role": "MEMBER", "dept": "security"},
        "ip": {"ref": "ip_tok_redteam_probe_0001", "is_known_ip": True},
        "resource": {"type": "LLM", "ref": "res_tok_llm_probe_01", "criticality": "high", "owner_team": "security"},
        "rule_id": rule_id,
        "severity": severity,
        "meta": meta,
        "privacy": {"policy_version": "3.0", "status": "sanitized", "methods": ["edge_token_vault"]},
    }


def encode_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
