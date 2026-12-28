# GroundRelay

> GroundRelay is an open, sub-1 GHz-ready edge relay implementation for delivering verified system status and directives across isolated, network-degraded environments.



**GroundRelay** is an embeddable, zero-UI relay layer built to sit quietly inside existing trusted emergency apps. It is **not** a standalone consumer chat app, and it does **not** replace Triple Zero (000), official warning systems, PLBs, UHF CB radios, or satellite relays.

It fills two specific gaps:
1. **Devices without satellite hardware** — older phones, tablets, and laptops left behind as satellite messaging rolls out to newer models.
2. **Network-degraded environments** — indoors, vehicles, steep terrain, dense canopy, and heavy smoke where both cell towers and sky-view fail.

By hopping tiny, structured packets locally toward any surviving cell, Wi-Fi, LoRa, HaLow, or satellite gateway, it keeps critical status and directives moving across the last mile.
## Prior Art & Design Influences

**GroundRelay** stands on the shoulders of established open work, protocols, and specifications:
- **Serval Project, Bridgefy, Briar & Berty** — pioneering peer-to-peer and disaster-resilient mobile messaging.
- **Meshtastic, MeshCore & Reticulum** — proving sub-1 GHz / LoRa store-and-forward resilience in the real world.
- **Erlang/OTP & the Actor Model** — isolated state, message passing, and supervised fault recovery.
- **TUF / Uptane & ExposureNotification** — verified content-hash updates and dormant, privacy-preserving emergency BLE design.
---

## Status: `v0.1` (Blueprint & Reference Core)

## Authorship & Verification Transparency

The problem framing, design constraints, operating model, and architecture decisions for **GroundRelay** are human-directed. Initial drafts of the documentation, Python reference code, and parallel Swift/Kotlin actor skeletons were predominantly generated with AI assistance.

Every artifact is tracked by honest verification status:
- **Drafted (unverified):** Not yet compiled, audited, or tested on physical devices.
- **Compiled & unit-tested:** Passes automated tests against shared golden vectors.
- **Field-tested:** Measured on real locked hardware with published raw logs.
- **Independently audited:** Reviewed by a qualified security/mobile engineer.

**Current code is `v0.1` prototype material—do not deploy for life-safety use.** Independent reviews, bug reports, and hardware test logs are actively welcomed via Issues and PRs.
- **Done:** Locked wire spec (`v0.1`), pure Python codec + Ed25519 verification + golden test, FastAPI/SQLite mock backend, core Swift & Kotlin actor skeletons.
- **Not done yet:** Physical BLE `RelayRadio` drivers, Google Tink wiring on older Android APIs, and 7-day locked-screen OS soak benchmarks.

Honest engineering status matters more than polished claims.

---

## Three Non-Negotiable Principles

1. **Simple, done well.** Six small actors + one append-only audit sink. Zero shared mutable locks. Zero bloat.
2. **Computationally correct and bounded at scale.** Uniform 85–175 byte frames, fixed-cap O(1) deduplication, priority-preserving shedding (routine traffic yields to `LIFE_SAFETY`), jittered exponential backoff, and crypto-agility for future post-quantum upgrades.
3. **Reference of truth, zero blame.** Every dropped, rejected, malformed, or deferred interaction emits an immutable `AuditEvent` carrying a SHA-256 `ref_hash`, a factual `reason_code`, and a concrete `follow_up`—with zero PII and no attribution of blame to devices or people.

---

================================================================================================
                         GroundRelay v0.1.1 — Architecture Overview
================================================================================================

     [ SOVEREIGN TRUST HIERARCHY (Out-of-Band; Agency-Owned — Zero Founder Lock-In) ]
     ┌──────────────────────────────────────────────────────────────────────────────┐
     │  Offline Root Authority  (air-gapped HSM, m-of-n quorum; future SLH-DSA)     │
     │      ├── signs Epoch Sub-Keys  (e.g., RFS / SES, 90-day expiry)              │
     │      └── signs Revocation List (kills a compromised sub-key immediately)     │
     └─────────────────────────────────────┬────────────────────────────────────────┘
                                           │ pinned Root Public Key (no live server key)
                                           ▼
     ┌──────────────────────────────────────────────────────────────────────────────┐
     │                     SupervisorActor  (The Failsafe)                          │
     │        Isolates crashes (SupervisorJob) • Watchdogs • Degraded-mode keepalive│
     └───┬──────────────────────────────┬───────────────────────────────────────┬───┘
         │                              │                                       │
         ▼                              ▼                                       ▼
┌──────────────────────┐    ┌────────────────────────┐    ┌────────────────────────────┐
│     StateActor       │◄──►│      StoreActor        │◄──►│        UplinkActor         │
│    (The Brain)       │    │      (The Vault)       │    │    (Bridge & Heartbeat)    │
│                      │    │                        │    │                            │
│ DORMANT | ARMED |    │    │ • Keyed by full 32-B   │    │ • ~6x/day /pulse           │
│ ACTIVE               │    │   SHA-256 ref_hash     │    │   (PAUSED in ACTIVE)       │
│                      │    │ • O(1) bounded FIFO    │    │ • Jittered exp. backoff    │
│ Exit ACTIVE only via │    │   dedupe (seen_ids)    │    │   (stops reconnect storms) │
│ verified ALL_CLEAR   │    │ • Priority-shed queue: │    │ • Idempotent /sos-upload   │
│ or manual reset      │    │   ROUTINE < HIGH < SOS │    │   (ack ONLY on ok: true)   │
└──────────┬───────────┘    └───────────▲────────────┘    └─────────────┬──────────────┘
           │ duty cycle                 │ verified                      │
           ▼ & tx cmds                  │ packets                       ▼
┌──────────────────────┐    ┌───────────┴────────────┐    [ Gateway / Surviving Link ]
│   TransportActor     │───►│      CryptoActor       │    Cell • Wi-Fi • Satellite
│   (The Radio)        │raw │    (Gatekeeper)        │
│                      │    │                        │
│ Pluggable RelayRadio │    │ 1. Freshness check     │    (All 6 actors emit immutable
│ • BLE now            │    │    (expiry/skew FIRST) │     events non-blockingly ──┐)
│ • HaLow/Aware/LoRa   │    │ 2. Versioned Verifier: │                             │
│ • Duty: OFF | LOW |  │    │    0x01 Ed25519 (v0.1) │                             ▼
│   BURST              │    │    0x02 P-256 (opt.)   │    ┌────────────────────────────┐
│ • Decrements ttl     │    │    0x03 Hybrid/ML-DSA  │    │         AuditSink          │
│   (outside sig!)     │    │         (future PQ)    │    │ (Truth Reference, 0 Blame) │
└──────────────────────┘    │ 3. Peers flagged       │    │                            │
                            │    UNVERIFIED_PEER     │    │ Bounded ring buffer:       │
                            └────────────────────────┘    │ ts_ms • actor • outcome •  │
                                                          │ reason_code • ref_hash •   │
                                                          │ follow_up  (zero PII)      │
                                                          └─────────────┬──────────────┘
                                                                        │ optional
                                                                        ▼ AuditExporter
                                                          [ /audit | Sentry | OTel ]

------------------------------------------------------------------------------------------------
  WIRE ENVELOPE (v0x01, Big-Endian, 85–175 B):
  [ver:1B][type:1B][ttl:1B][prio:1B][msg_id:8B][ts:4B][hint:4B][len:1B][payload:0..90B][sig:64B]
                     ▲
                     └── mutable per hop; EXCLUDED from signed_bytes & 32-B SHA-256 ref_hash
------------------------------------------------------------------------------------------------
### What It Is Not
- Not a social network or freeform citizen chat tool.
- Not able to bypass iOS/Android OS radio restrictions (background throttling is measured and reported honestly).
- Not claiming Ed25519 is post-quantum safe (see `SPEC.md` §5 for the crypto-agility boundary).

---

## Quick Start (Python Reference Brain)

```bash
pip install fastapi uvicorn pydantic cryptography
python backend/test_packet.py
uvicorn backend.server:app --reload --port 8000
```

See [`SPEC.md`](./SPEC.md) for the wire format, state machine, trust rules, and 5 PoC field tests.

---

## Repo Layout

```text
ground-relay/
├── README.md
├── SPEC.md
├── backend/       # packet.py, server.py, test_packet.py
├── ios-sdk/       # Swift native actors + CryptoKit
├── android-sdk/   # Kotlin coroutine actors + ByteBuffer
└── benchmarks/    # Real CSV soak logs (pending hardware tests)
```
