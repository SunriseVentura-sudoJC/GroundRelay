"""
GroundRelay v0.1 — Adversarial Stress & Invariant Breaker Suite.
Run: python backend/stress_test.py
Requires: pip install cryptography
"""
from __future__ import annotations

import hashlib
import os
import random
import struct
import time
from collections import OrderedDict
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
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 21
SIG_LEN = 64
MAX_PAYLOAD_LEN = 90
MIN_FRAME_LEN = HEADER_LEN + SIG_LEN      # 85
MAX_FRAME_LEN = HEADER_LEN + MAX_PAYLOAD_LEN + SIG_LEN  # 175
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


class RelayState(IntEnum):
    DORMANT = 0
    ARMED = 1
    ACTIVE = 2


@dataclass(frozen=True)
class AuditEvent:
    ts_ms: int
    actor: str
    outcome: str
    reason_code: str
    ref_hash: str   # full 32-byte SHA-256 (64 hex chars)
    follow_up: str


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assert_valid_audit(ev: Optional[AuditEvent]) -> None:
    assert ev is not None, "Expected AuditEvent on fault/decision"
    assert len(ev.ref_hash) == 64, f"Expected 64-char SHA-256, got {len(ev.ref_hash)}"
    int(ev.ref_hash, 16)  # valid hex
    assert ev.reason_code and ev.follow_up and ev.actor and ev.outcome


@dataclass(frozen=True)
class Packet:
    version: int
    msg_type: MsgType
    ttl: int
    priority: Priority
    msg_id: bytes
    timestamp: int
    sender_hint: bytes
    payload: bytes
    signature: bytes

    def signed_bytes(self) -> bytes:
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
        return sha256_hex(self.signed_bytes())

    def encode(self) -> bytes:
        # Strict caller validation (prevents silent truncation or struct crashes)
        if not (0 <= self.ttl <= 255):
            raise ValueError("ttl out of uint8 range")
        if not (0 <= self.timestamp <= 0xFFFFFFFF):
            raise ValueError("timestamp out of uint32 range")
        if len(self.msg_id) != 8 or len(self.sender_hint) != 4:
            raise ValueError("bad id/hint length")
        if len(self.payload) > MAX_PAYLOAD_LEN or len(self.signature) != SIG_LEN:
            raise ValueError("bad payload/sig length")
        header = struct.pack(
            HEADER_FMT,
            self.version, int(self.msg_type), self.ttl, int(self.priority),
            self.msg_id, self.timestamp, self.sender_hint, len(self.payload),
        )
        return header + self.payload + self.signature

    def decrement_ttl(self) -> Tuple[Optional["Packet"], AuditEvent]:
        now_ms = int(time.time() * 1000)
        if self.ttl <= 0:
            return None, AuditEvent(now_ms, "StateActor", "DROPPED", "TTL_EXHAUSTED",
                                    self.ref_hash(), "DELIVER_LOCAL_ONLY")
        nxt = Packet(self.version, self.msg_type, self.ttl - 1, self.priority,
                     self.msg_id, self.timestamp, self.sender_hint, self.payload, self.signature)
        return nxt, AuditEvent(now_ms, "StateActor", "FORWARDED", f"TTL_{self.ttl}_TO_{nxt.ttl}",
                               self.ref_hash(), "QUEUE_TRANSMIT")


def decode_packet(raw: bytes) -> Tuple[Optional[Packet], Optional[AuditEvent]]:
    now_ms = int(time.time() * 1000)
    ref = sha256_hex(raw)
    if len(raw) < MIN_FRAME_LEN:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "FRAME_TOO_SHORT", ref, "DISCARD_FRAME")
    if len(raw) > MAX_FRAME_LEN:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "FRAME_TOO_LONG", ref, "DISCARD_FRAME")

    version, mtype_i, ttl, prio_i, msg_id, ts, sender_hint, plen = struct.unpack(
        HEADER_FMT, raw[:HEADER_LEN]
    )
    if version != VERSION:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "UNSUPPORTED_VERSION", ref, "CHECK_SDK_UPDATE")
    try:
        msg_type = MsgType(mtype_i)
    except ValueError:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "UNKNOWN_MSG_TYPE", ref, "DISCARD_FRAME")
    try:
        priority = Priority(prio_i)
    except ValueError:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "INVALID_PRIORITY", ref, "DISCARD_FRAME")
    if plen > MAX_PAYLOAD_LEN:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "PAYLOAD_OVER_LIMIT", ref, "DISCARD_FRAME")
    if len(raw) != HEADER_LEN + plen + SIG_LEN:
        return None, AuditEvent(now_ms, "TransportActor", "REJECTED", "LENGTH_MISMATCH", ref, "CHECK_BLE_FRAMING")

    return Packet(version, msg_type, ttl, priority, msg_id, ts, sender_hint,
                  raw[HEADER_LEN:HEADER_LEN + plen], raw[HEADER_LEN + plen:]), None


def verify_trust(
    pkt: Packet,
    agency_pub: Ed25519PublicKey,
    now_sec: Optional[int] = None,
    max_age_sec: int = 24 * 3600,
    max_future_skew_sec: int = 300,
) -> Tuple[Optional[TrustState], AuditEvent]:
    """Hardened v0.1.1: checks freshness BEFORE expensive signature math (DoS/battery guard)."""
    now = int(time.time()) if now_sec is None else now_sec
    now_ms = now * 1000
    ref = pkt.ref_hash()

    if pkt.timestamp > now + max_future_skew_sec:
        return None, AuditEvent(now_ms, "CryptoActor", "REJECTED", "TIMESTAMP_IN_FUTURE",
                                ref, "DROP_CLOCK_SKEW_OR_BAD")
    if now - pkt.timestamp > max_age_sec:
        return None, AuditEvent(now_ms, "CryptoActor", "REJECTED", "PACKET_EXPIRED",
                                ref, "DROP_STALE_PACKET")

    if pkt.msg_type in (MsgType.OFFICIAL_ALERT, MsgType.PRE_ALERT_TRIGGER):
        try:
            agency_pub.verify(pkt.signature, pkt.signed_bytes())
            return TrustState.AGENCY_VERIFIED, AuditEvent(
                now_ms, "CryptoActor", "VERIFIED", "AGENCY_SIG_OK", ref, "PERSIST_AND_ROUTE"
            )
        except InvalidSignature:
            return None, AuditEvent(
                now_ms, "CryptoActor", "REJECTED", "INVALID_SIGNATURE", ref, "DROP_AND_CHECK_KEY_EPOCH"
            )
    return TrustState.UNVERIFIED_PEER, AuditEvent(
        now_ms, "CryptoActor", "ACCEPTED", "UNVERIFIED_PEER_PACKET", ref, "PERSIST_AS_UNVERIFIED"
    )


def sign_official(pkt: Packet, priv: Ed25519PrivateKey) -> Packet:
    sig = priv.sign(pkt.signed_bytes())
    return Packet(pkt.version, pkt.msg_type, pkt.ttl, pkt.priority,
                  pkt.msg_id, pkt.timestamp, pkt.sender_hint, pkt.payload, sig)


# ---------------- ATTACK SUITE ----------------

def test_1_every_single_bit_flip(priv: Ed25519PrivateKey, pub: Ed25519PublicKey, now: int) -> None:
    base = sign_official(
        Packet(1, MsgType.OFFICIAL_ALERT, ttl=5, priority=Priority.LIFE_SAFETY,
               msg_id=b"\x01\x02\x03\x04\x05\x06\x07\x08", timestamp=now,
               sender_hint=b"\x00\x00\x00\x01", payload=b"EVACUATE NOW - ZONE B", signature=ZERO_SIG),
        priv,
    )
    raw = base.encode()
    orig_ref = base.ref_hash()
    non_ttl_checked = 0
    ttl_checked = 0

    for byte_idx in range(len(raw)):
        for bit in range(8):
            mut = bytearray(raw)
            mut[byte_idx] ^= (1 << bit)
            pkt, err = decode_packet(bytes(mut))
            if byte_idx == 2:  # mutable TTL byte
                assert err is None and pkt is not None
                trust, ev = verify_trust(pkt, pub, now_sec=now)
                assert trust == TrustState.AGENCY_VERIFIED
                assert pkt.ref_hash() == orig_ref
                ttl_checked += 1
            else:
                non_ttl_checked += 1
                if err is not None:
                    assert_valid_audit(err)
                else:
                    assert pkt is not None
                    trust, ev = verify_trust(pkt, pub, now_sec=now)
                    assert_valid_audit(ev)
                    assert trust != TrustState.AGENCY_VERIFIED, (
                        f"BREACH! Bit flip at byte={byte_idx} bit={bit} stayed AGENCY_VERIFIED!"
                    )

    print(f"[PASS] 1. Bit-flip matrix: {ttl_checked}/8 TTL bits survived; "
          f"{non_ttl_checked}/{non_ttl_checked} non-TTL flips blocked from AGENCY_VERIFIED.")


def test_2_fuzz_garbage_50k(pub: Ed25519PublicKey, now: int) -> None:
    rng = random.Random(42)
    edge_frames = [
        b"", b"\x00" * 84, b"\x00" * 85, b"\xFF" * 175, b"\xFF" * 176,
        b"\x01" + b"\x00" * 174, b"\x01\x01\x05\x02" + b"\x00" * 81,
    ]
    total = 50_000
    rejected = 0
    for i in range(total):
        frame = edge_frames[i] if i < len(edge_frames) else rng.randbytes(rng.randint(0, 260))
        pkt, err = decode_packet(frame)
        if err is not None:
            assert_valid_audit(err)
            rejected += 1
        else:
            assert pkt is not None
            trust, ev = verify_trust(pkt, pub, now_sec=now)
            assert_valid_audit(ev)
            assert trust != TrustState.AGENCY_VERIFIED, "Random bytes forged agency signature!"
    print(f"[PASS] 2. Fuzzing: {total:,} random/boundary frames, 0 crashes, "
          f"{rejected:,} rejected at decoder, 0 forged agency alerts.")


def test_3_hop_chain_and_exhaustion(priv: Ed25519PrivateKey, pub: Ed25519PublicKey, now: int) -> None:
    pkt = sign_official(
        Packet(1, MsgType.OFFICIAL_ALERT, ttl=5, priority=Priority.LIFE_SAFETY,
               msg_id=os.urandom(8), timestamp=now, sender_hint=b"\x00\x00\x00\x01",
               payload=b"SHELTER OPEN - HALL 2", signature=ZERO_SIG),
        priv,
    )
    orig_ref = pkt.ref_hash()
    for expected_ttl in (4, 3, 2, 1, 0):
        pkt, ev = pkt.decrement_ttl()
        assert pkt is not None and pkt.ttl == expected_ttl
        assert_valid_audit(ev)
        assert pkt.ref_hash() == orig_ref
        trust, _ = verify_trust(pkt, pub, now_sec=now)
        assert trust == TrustState.AGENCY_VERIFIED

    stopped, end_ev = pkt.decrement_ttl()
    assert stopped is None and end_ev.reason_code == "TTL_EXHAUSTED"
    assert_valid_audit(end_ev)
    print("[PASS] 3. Hop chain: 5→0 preserved Ed25519 + ref_hash; stopped cleanly at TTL_EXHAUSTED.")


def test_4_replay_and_clock_skew(priv: Ed25519PrivateKey, pub: Ed25519PublicKey, now: int) -> None:
    stale = sign_official(
        Packet(1, MsgType.OFFICIAL_ALERT, ttl=5, priority=Priority.LIFE_SAFETY,
               msg_id=os.urandom(8), timestamp=now - 48 * 3600, sender_hint=b"\x00\x00\x00\x01",
               payload=b"OLD EVAC ORDER", signature=ZERO_SIG),
        priv,
    )
    t1, ev1 = verify_trust(stale, pub, now_sec=now)
    assert t1 is None and ev1.reason_code == "PACKET_EXPIRED"

    future = sign_official(
        Packet(1, MsgType.OFFICIAL_ALERT, ttl=5, priority=Priority.LIFE_SAFETY,
               msg_id=os.urandom(8), timestamp=now + 3600, sender_hint=b"\x00\x00\x00\x01",
               payload=b"FUTURE ORDER", signature=ZERO_SIG),
        priv,
    )
    t2, ev2 = verify_trust(future, pub, now_sec=now)
    assert t2 is None and ev2.reason_code == "TIMESTAMP_IN_FUTURE"
    print("[PASS] 4. Replay & clock skew: stale and future validly-signed alerts both rejected.")


def test_5_priority_flood_and_bounded_memory() -> None:
    max_queue, max_seen = 256, 2048
    queue: list[Tuple[int, str, str]] = []  # (priority, msg_id, ref_hash)
    seen: OrderedDict[str, bool] = OrderedDict()
    rng = random.Random(7)

    safety_ids = set()
    # Inject 100 LIFE_SAFETY beacons mixed inside 9,900 ROUTINE flood packets + 2,000 duplicates
    events = [(Priority.ROUTINE, f"r-{i}") for i in range(9_900)]
    for i in range(100):
        mid = f"sos-{i}"
        safety_ids.add(mid)
        events.append((Priority.LIFE_SAFETY, mid))
    rng.shuffle(events)
    events += [(Priority.ROUTINE, f"r-{i % 500}") for i in range(2_000)]  # replay dupes

    for prio, mid in events:
        if mid in seen:
            continue
        if len(queue) >= max_queue:
            victim_idx = min(range(len(queue)), key=lambda i: queue[i][0])
            if prio >= queue[victim_idx][0]:
                queue.pop(victim_idx)
            else:
                continue
        if len(seen) >= max_seen:
            seen.popitem(last=False)
        seen[mid] = True
        queue.append((int(prio), mid, sha256_hex(mid.encode())))
        assert len(queue) <= max_queue
        assert len(seen) <= max_seen

    surviving_safety = {mid for _, mid, _ in queue if mid in safety_ids}
    assert surviving_safety == safety_ids, f"Lost {len(safety_ids - surviving_safety)} SOS beacons!"
    print(f"[PASS] 5. Flood & bounds: 12,000 packets hammered; queue≤{max_queue}, seen≤{max_seen}, "
          f"{len(surviving_safety)}/100 LIFE_SAFETY beacons survived.")


def test_6_state_machine_unverified_reset_blocked() -> None:
    def step(state: RelayState, trigger: str, verified: bool) -> RelayState:
        if state == RelayState.DORMANT and trigger == "PRE_ALERT":
            return RelayState.ARMED
        if state in (RelayState.DORMANT, RelayState.ARMED) and trigger == "MANUAL_ACTIVE":
            return RelayState.ACTIVE
        if state == RelayState.ARMED and trigger == "BEACON_WAKE" and verified:
            return RelayState.ACTIVE
        if state in (RelayState.ARMED, RelayState.ACTIVE) and trigger == "ALL_CLEAR" and verified:
            return RelayState.DORMANT
        if trigger == "MANUAL_RESET":
            return RelayState.DORMANT
        return state

    for st in (RelayState.ARMED, RelayState.ACTIVE):
        assert step(st, "ALL_CLEAR", verified=False) == st, "Unverified ALL_CLEAR exited emergency!"
    assert step(RelayState.ACTIVE, "ALL_CLEAR", verified=True) == RelayState.DORMANT
    assert step(RelayState.ARMED, "BEACON_WAKE", verified=False) == RelayState.ARMED
    assert step(RelayState.ARMED, "BEACON_WAKE", verified=True) == RelayState.ACTIVE
    print("[PASS] 6. State machine: unverified ALL_CLEAR and fake wake beacons blocked.")


if __name__ == "__main__":
    t0 = time.perf_counter()
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    now = int(time.time())

    test_1_every_single_bit_flip(priv, pub, now)
    test_2_fuzz_garbage_50k(pub, now)
    test_3_hop_chain_and_exhaustion(priv, pub, now)
    test_4_replay_and_clock_skew(priv, pub, now)
    test_5_priority_flood_and_bounded_memory()
    test_6_state_machine_unverified_reset_blocked()

    elapsed = time.perf_counter() - t0
    print(f"\nALL 6 ADVERSARIAL SUITES PASSED in {elapsed:.2f}s.")
