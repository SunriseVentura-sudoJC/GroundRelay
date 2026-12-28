from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

VERSION = 0x01
HEADER_FMT = ">BBBB8sI4sB"
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 21 bytes
SIG_LEN = 64
MAX_PAYLOAD_LEN = 90
MIN_FRAME_LEN = HEADER_LEN + SIG_LEN      # 85 bytes
MAX_FRAME_LEN = HEADER_LEN + MAX_PAYLOAD_LEN + SIG_LEN  # 175 bytes
ZERO_SIG = b"\x00" * SIG_LEN


class MsgType(IntEnum):
    OFFICIAL_ALERT = 0x01
    SOS_BEACON = 0x02
    ACK = 0x03
    PRE_ALERT_TRIGGER = 0x04


class Priority(IntEnum):
    ROUTINE = 0
    HIGH = 1
    LIFE_SAFETY = 2


class TrustState(IntEnum):
    UNVERIFIED_PEER = 0
    AGENCY_VERIFIED = 1


@dataclass(frozen=True)
class AuditEvent:
    """Immutable, zero-blame reference of truth for any fault/drop/decision."""
    ts_ms: int
    actor: str
    outcome: str       # e.g. "REJECTED", "DROPPED", "VERIFIED", "FORWARDED"
    reason_code: str   # factual enum-like string, never blames a person/device
    ref_hash: str      # 16-char hex SHA-256 prefix (content reference, zero PII)
    follow_up: str     # concrete next action / recovery hint


def _now_ms() -> int:
    return int(time.time() * 1000)


def raw_ref_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()  # full 32 bytes (64 hex chars); slice [:16] only when printing!

@dataclass(frozen=True)
class Packet:
    version: int
    msg_type: MsgType
    ttl: int
    priority: Priority
    msg_id: bytes        # 8 bytes
    timestamp: int       # uint32 unix seconds
    sender_hint: bytes   # 4 bytes (ephemeral, non-identifying)
    payload: bytes       # <= 90 bytes
    signature: bytes     # 64 bytes

    def signed_bytes(self) -> bytes:
        """All immutable fields — explicitly excludes mutable hop-counter `ttl`."""
        return (
            struct.pack(
                ">BBB8sI4sB",
                self.version,
                int(self.msg_type),
                int(self.priority),
                self.msg_id,
                self.timestamp,
                self.sender_hint,
                len(self.payload),
            )
            + self.payload
        )

    def ref_hash(self) -> str:
        """Stable content reference identical across every hop."""
        return raw_ref_hash(self.signed_bytes())

    def encode(self) -> bytes:
        header = struct.pack(
            HEADER_FMT,
            self.version,
            int(self.msg_type),
            self.ttl,
            int(self.priority),
            self.msg_id,
            self.timestamp,
            self.sender_hint,
            len(self.payload),
        )
        return header + self.payload + self.signature

    def with_decremented_ttl(self, actor: str = "StateActor") -> Tuple[Optional["Packet"], AuditEvent]:
        if self.ttl <= 0:
            return None, AuditEvent(
                ts_ms=_now_ms(),
                actor=actor,
                outcome="DROPPED",
                reason_code="TTL_EXHAUSTED",
                ref_hash=self.ref_hash(),
                follow_up="DELIVER_LOCAL_ONLY",
            )
        nxt = Packet(
            version=self.version,
            msg_type=self.msg_type,
            ttl=self.ttl - 1,
            priority=self.priority,
            msg_id=self.msg_id,
            timestamp=self.timestamp,
            sender_hint=self.sender_hint,
            payload=self.payload,
            signature=self.signature,
        )
        return nxt, AuditEvent(
            ts_ms=_now_ms(),
            actor=actor,
            outcome="FORWARDED",
            reason_code=f"TTL_{self.ttl}_TO_{nxt.ttl}",
            ref_hash=self.ref_hash(),
            follow_up="QUEUE_TRANSMIT",
        )


def decode_packet(raw: bytes, actor: str = "TransportActor") -> Tuple[Optional[Packet], Optional[AuditEvent]]:
    """Fail-closed decoder. Never throws on truncated or malformed radio frames."""
    ref = raw_ref_hash(raw)

    if len(raw) < MIN_FRAME_LEN:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "FRAME_TOO_SHORT", ref, "DISCARD_FRAME")
    if len(raw) > MAX_FRAME_LEN:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "FRAME_TOO_LONG", ref, "DISCARD_FRAME")

    version, mtype_i, ttl, prio_i, msg_id, ts, sender_hint, plen = struct.unpack(
        HEADER_FMT, raw[:HEADER_LEN]
    )

    if version != VERSION:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "UNSUPPORTED_VERSION", ref, "CHECK_SDK_UPDATE")
    try:
        msg_type = MsgType(mtype_i)
    except ValueError:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "UNKNOWN_MSG_TYPE", ref, "DISCARD_FRAME")
    try:
        priority = Priority(prio_i)
    except ValueError:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "INVALID_PRIORITY", ref, "DISCARD_FRAME")
    if plen > MAX_PAYLOAD_LEN:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "PAYLOAD_OVER_LIMIT", ref, "DISCARD_FRAME")
    if len(raw) != HEADER_LEN + plen + SIG_LEN:
        return None, AuditEvent(_now_ms(), actor, "REJECTED", "LENGTH_MISMATCH", ref, "CHECK_BLE_FRAMING")

    payload = raw[HEADER_LEN : HEADER_LEN + plen]
    signature = raw[HEADER_LEN + plen :]

    return Packet(version, msg_type, ttl, priority, msg_id, ts, sender_hint, payload, signature), None


def sign_official(pkt: Packet, priv: Ed25519PrivateKey) -> Packet:
    sig = priv.sign(pkt.signed_bytes())
    return Packet(
        pkt.version, pkt.msg_type, pkt.ttl, pkt.priority,
        pkt.msg_id, pkt.timestamp, pkt.sender_hint, pkt.payload, sig,
    )


def verify_trust(
    pkt: Packet, agency_pub: Ed25519PublicKey, actor: str = "CryptoActor"
) -> Tuple[Optional[TrustState], AuditEvent]:
    """Enforces single cryptographic trust boundary."""
    ref = pkt.ref_hash()

    if pkt.msg_type in (MsgType.OFFICIAL_ALERT, MsgType.PRE_ALERT_TRIGGER):
        try:
            agency_pub.verify(pkt.signature, pkt.signed_bytes())
            return TrustState.AGENCY_VERIFIED, AuditEvent(
                _now_ms(), actor, "VERIFIED", "AGENCY_SIG_OK", ref, "PERSIST_AND_ROUTE"
            )
        except InvalidSignature:
            return None, AuditEvent(
                _now_ms(), actor, "REJECTED", "INVALID_SIGNATURE", ref, "DROP_AND_CHECK_KEY_EPOCH"
            )

    return TrustState.UNVERIFIED_PEER, AuditEvent(
        _now_ms(), actor, "ACCEPTED", "UNVERIFIED_PEER_PACKET", ref, "PERSIST_AS_UNVERIFIED"
    )
