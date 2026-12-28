from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from packet import (
    ZERO_SIG,
    MsgType,
    Packet,
    Priority,
    decode_packet,
    sign_official,
    verify_trust,
)

DB_PATH = os.environ.get("POC_DB", "poc.db")
app = FastAPI(title="Emergency Relay PoC Backend", version="0.1.0")

# Ephemeral dev keypair (for PoC; pin exported pubkey hex in Android/iOS builds)
_PRIV_KEY = Ed25519PrivateKey.generate()
_PUB_KEY = _PRIV_KEY.public_key()
PUB_KEY_HEX = _PUB_KEY.public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
).hex()


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS pulses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_ms INTEGER NOT NULL,
            install_hash TEXT NOT NULL,
            body_json TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS sos_beacons (
            ref_hash TEXT PRIMARY KEY,
            received_ms INTEGER NOT NULL,
            msg_type INTEGER NOT NULL,
            priority INTEGER NOT NULL,
            trust_state TEXT NOT NULL,
            raw_hex TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_ms INTEGER NOT NULL,
            actor TEXT NOT NULL,
            outcome TEXT NOT NULL,
            reason_code TEXT NOT NULL,
            ref_hash TEXT NOT NULL,
            follow_up TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn


def _record_audit(conn: sqlite3.Connection, ts_ms: int, actor: str, outcome: str,
                  reason_code: str, ref_hash: str, follow_up: str) -> None:
    conn.execute(
        "INSERT INTO audit_events (ts_ms, actor, outcome, reason_code, ref_hash, follow_up) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (ts_ms, actor, outcome, reason_code, ref_hash, follow_up),
    )


class PulseIn(BaseModel):
    install_hash: str = Field(max_length=32)
    sdk_version: str
    os: str
    state: str
    bt_authorized: bool
    bg_restricted: bool
    low_power_mode: bool
    crypto_self_test: str
    last_pulse_gap_mins: Optional[int] = None


class RawPacketIn(BaseModel):
    raw_hex: str


class AlertCreateIn(BaseModel):
    text: str = Field(max_length=90)
    priority: int = 2
    ttl: int = 5


class AuditBatchIn(BaseModel):
    events: List[dict]


@app.get("/public-key")
def get_public_key():
    return {"algorithm": "ed25519", "public_key_hex": PUB_KEY_HEX}


@app.post("/pulse")
def ingest_pulse(pulse: PulseIn):
    with _db() as conn:
        conn.execute(
            "INSERT INTO pulses (received_ms, install_hash, body_json) VALUES (?, ?, ?)",
            (int(time.time() * 1000), pulse.install_hash, pulse.model_dump_json()),
        )
    return {"ok": True}


@app.post("/sos-upload")
def upload_sos(body: RawPacketIn):
    try:
        if len(body.raw_hex) > 175 * 2:
    raise HTTPException(status_code=413, detail="RAW_HEX_OVER_LIMIT")
        raw = bytes.fromhex(body.raw_hex)
    except ValueError:
        raise HTTPException(status_code=422, detail="INVALID_HEX")

    pkt, err = decode_packet(raw, actor="GatewayAPI")
    with _db() as conn:
        if err is not None:
            _record_audit(conn, err.ts_ms, err.actor, err.outcome,
                          err.reason_code, err.ref_hash, err.follow_up)
            return {"ok": False, "audit": err.__dict__}

        trust, ev = verify_trust(pkt, _PUB_KEY, actor="GatewayCrypto")
        _record_audit(conn, ev.ts_ms, ev.actor, ev.outcome, ev.reason_code, ev.ref_hash, ev.follow_up)
        if trust is None:
            return {"ok": False, "audit": ev.__dict__}

        # Idempotent insert on immutable ref_hash (multiple gateways uploading same SOS = safe)
        cur = conn.execute(
            "INSERT OR IGNORE INTO sos_beacons "
            "(ref_hash, received_ms, msg_type, priority, trust_state, raw_hex) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (pkt.ref_hash(), int(time.time() * 1000), int(pkt.msg_type),
             int(pkt.priority), trust.name, body.raw_hex),
        )
        deduped = cur.rowcount == 0
    return {"ok": True, "ref_hash": pkt.ref_hash(), "duplicate": deduped, "trust": trust.name}


@app.post("/admin/alerts")
def issue_signed_alert(body: AlertCreateIn):
    raw_text = body.text.encode("utf-8")
    payload = raw_text[:90].decode("utf-8", errors="ignore").encode("utf-8")
    draft = Packet(
        version=1,
        msg_type=MsgType.OFFICIAL_ALERT,
        ttl=max(0, min(15, body.ttl)),
        priority=Priority(body.priority),
        msg_id=os.urandom(8),
        timestamp=int(time.time()),
        sender_hint=b"\x00\x00\x00\x01",
        payload=payload,
        signature=ZERO_SIG,
    )
    signed = sign_official(draft, _PRIV_KEY)
    return {
        "ref_hash": signed.ref_hash(),
        "raw_hex": signed.encode().hex(),
        "public_key_hex": PUB_KEY_HEX,
    }


@app.post("/audit")
def ingest_audit(batch: AuditBatchIn):
    with _db() as conn:
        for e in batch.events[:200]:  # bounded batch
            _record_audit(
                conn,
                int(e.get("ts_ms", time.time() * 1000)),
                str(e.get("actor", "unknown"))[:32],
                str(e.get("outcome", "UNKNOWN"))[:24],
                str(e.get("reason_code", "UNSPECIFIED"))[:48],
                str(e.get("ref_hash", "0" * 16))[:16],
                str(e.get("follow_up", "NONE"))[:48],
            )
    return {"ok": True, "ingested": min(len(batch.events), 200)}
