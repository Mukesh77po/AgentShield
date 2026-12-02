"""
AgentShield – Tamper-evident audit trail.

Each audit entry stores ``prev_hash`` and ``entry_hash`` where

    entry_hash = SHA-256(prev_hash || canonical_json(entry))

The chain makes silent deletion or modification of history detectable: any
edit invalidates every subsequent hash.  This is the practical part of the
"blockchain audit log" idea without a distributed ledger — no consensus, no
token, no operational overhead, but full tamper evidence for a single writer.

The chain is verified by ``GET /api/audit/verify`` and by the test suite.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any, Optional

from sqlmodel import Session, col, select

from ..models import AuditLog

GENESIS_HASH = "0" * 64


def canonical_payload(entry: AuditLog) -> str:
    """Deterministic serialisation of the fields covered by the hash."""
    return json.dumps(
        {
            "log_id": entry.log_id,
            "event_type": entry.event_type,
            "agent_id": entry.agent_id,
            "action_id": entry.action_id,
            "details": entry.details,
            "extra": entry.extra,
            "created_at": entry.created_at.isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def entry_hash(prev_hash: str, entry: AuditLog) -> str:
    return hashlib.sha256((prev_hash + canonical_payload(entry)).encode("utf-8")).hexdigest()


def append_audit(
    session: Session,
    *,
    event_type: str,
    agent_id: str,
    details: str,
    action_id: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
    created_at: Optional[datetime] = None,
) -> AuditLog:
    """
    Append one entry to the hash chain and return it.

    The caller owns the transaction: this function adds to the session but
    does not commit, so an action record and its audit entry commit atomically.
    """
    previous = session.exec(
        select(AuditLog).order_by(col(AuditLog.id).desc()).limit(1)
    ).first()
    prev_hash = previous.entry_hash if previous and previous.entry_hash else GENESIS_HASH

    entry = AuditLog(
        log_id=str(uuid.uuid4()),
        event_type=event_type,
        agent_id=agent_id,
        action_id=action_id,
        details=details,
        extra=json.dumps(metadata or {}, sort_keys=True),
        created_at=created_at or datetime.utcnow(),
        prev_hash=prev_hash,
    )
    entry.entry_hash = entry_hash(prev_hash, entry)
    session.add(entry)
    return entry


def verify_chain(session: Session) -> dict:
    """
    Recompute the chain from the beginning.

    Returns a report with ``valid``, the number of entries, the head hash and,
    if broken, the index of the first bad entry.
    """
    entries = session.exec(select(AuditLog).order_by(col(AuditLog.id))).all()
    prev = GENESIS_HASH
    for index, entry in enumerate(entries):
        expected = entry_hash(prev, entry)
        if entry.prev_hash != prev or entry.entry_hash != expected:
            return {
                "valid": False,
                "entries": len(entries),
                "broken_at_index": index,
                "broken_log_id": entry.log_id,
                "expected_hash": expected,
                "stored_hash": entry.entry_hash,
            }
        prev = entry.entry_hash or expected
    return {
        "valid": True,
        "entries": len(entries),
        "head_hash": prev,
        "algorithm": "sha256(prev_hash || canonical_json(entry))",
    }


__all__ = ["GENESIS_HASH", "append_audit", "verify_chain", "entry_hash", "canonical_payload"]
