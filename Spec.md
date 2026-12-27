# GroundRelay Technical Specification (`v0.1`)

## 1. Operating Model & Lifecycle States

GroundRelay embeds inside a host emergency app and stays radio-silent outside crises.

| State | Radio (`TransportActor`) | Telemetry (`UplinkActor`) | Entry Triggers |
| :--- | :--- | :--- | :--- |
| **`DORMANT`** | `OFF` | Best-effort `~4h` anonymous `/pulse` | Default; signed `ALL_CLEAR`; manual reset |
| **`ARMED`** | `OFF` | Best-effort `~4h` anonymous `/pulse` | Geo-targeted pre-alert push before outage |
| **`ACTIVE`** | Duty-cycled `LOW_POWER_RELAY` / `BURST` | **Paused** (battery + uplink reserved for SOS) | Manual trigger; verified wake beacon |

**Exit invariant:** An unverified signal **must never** exit `ACTIVE` or `ARMED`. Only an agency-verified `ALL_CLEAR` or explicit manual user reset may stand down.

---

## 2. Wire Format (`version = 0x01`, Big-Endian)

Fixed envelope (85–175 bytes) designed to traverse BLE today and bridge onto LoRa/satellite links without reframing.

| Offset | Field | Size | Notes |
| :---: | :--- | :---: | :--- |
| `0` | `version` | 1 B | `0x01` (crypto-agility selector) |
| `1` | `msg_type` | 1 B | `0x01` `OFFICIAL_ALERT` · `0x02` `SOS_BEACON` · `0x03` `ACK` · `0x04` `PRE_ALERT_TRIGGER` |
| `2` | `ttl` | 1 B | Hop counter (`0..255`), decremented per hop |
| `3` | `priority` | 1 B | `0` `ROUTINE` · `1` `HIGH` · `2` `LIFE_SAFETY` |
| `4` | `msg_id` | 8 B | Random ID for O(1) loop-stopping deduplication |
| `12` | `timestamp` | 4 B | Unix epoch seconds (`uint32`) |
| `16` | `sender_hint` | 4 B | Ephemeral non-identifying hint |
| `20` | `payload_len` | 1 B | `0..90` bytes |
| `21` | `payload` | `0..90 B` | Compact binary/UTF-8 payload |
| `21+N` | `signature` | 64 B | Ed25519 signature slot |

### Critical Hop Invariant
`ttl` mutates at every relay hop and is **excluded** from both `signed_bytes` and `ref_hash`:

```text
signed_bytes = version || msg_type || priority || msg_id || timestamp || sender_hint || payload_len || payload
ref_hash     = sha256(signed_bytes).hexdigest()   # full 32 bytes (64 hex chars)
```

- If a frame fails decoding before parsing, `ref_hash = sha256(raw_bytes).hexdigest()`.
- Short 16-char prefixes are for human display only; storage keys, dedupe, and audit logs keep the full 32-byte digest.

---

## 3. Bounded Memory & Scaling Invariants

- **Deduplication (`StoreActor`):** Fixed-cap FIFO ring (`maxSeen = 2048` in PoC). O(1) lookup, insert, and eviction.
- **Queueing (`StoreActor`):** Fixed-cap buffer (`maxQueue = 256` in PoC). On overflow, evicts lowest-priority oldest entry; if all stored packets outrank incoming, rejects incoming. *(For high-density hubs, split into 3 per-priority FIFO deques for strict O(1) eviction.)*
- **Backoff (`UplinkActor`):** Exponential backoff capped and jittered (`[0.5, 1.0]`) to prevent synchronized reconnect storms on surviving towers or satellite links.
- **Idempotency:** Backend `/sos-upload` deduplicates on `ref_hash`. Devices call `store.ack(ref_hash)` only after confirmed `{"ok": true}`.

---

## 4. Zero-Blame `AuditEvent` Contract

Every drop, rejection, deferral, verification, or transition emits an immutable record:

| Field | Type | Rule |
| :--- | :--- | :--- |
| `ts_ms` | `int64` | Local event timestamp |
| `actor` | `string` | Originating actor (`StateActor`, `CryptoActor`, etc.) |
| `outcome` | `string` | `REJECTED`, `DROPPED`, `EVICTED`, `DEFERRED`, `VERIFIED`, `TRANSITION`, `UPLOADED` |
| `reason_code` | `string` | Factual protocol/system code (never names a person/peer) |
| `ref_hash` | `string` | Full SHA-256 hex digest (content reference, zero PII) |
| `follow_up` | `string` | Concrete next action or recovery path |

**Privacy-safe `/pulse` payload (non-emergency only):** Contains `install_hash`, `sdk_version`, `os`, `state`, `bt_authorized`, `bg_restricted`, `low_power_mode`, `crypto_self_test`, and `last_pulse_gap_mins`. No fine GPS, no nearby peer IDs, no personal data.

---

## 5. Trust Boundary & Post-Quantum Path

- **`0x01` & `0x04` (Official):** MUST verify Ed25519 against the pinned 32-byte agency public key. Failure drops the frame immediately—never stored, never displayed, never relayed.
- **`0x02` & `0x03` (Peer):** Explicitly marked `UNVERIFIED_PEER` in `v0.1` until peer-key attestation is specified.
- **Hashing:** SHA-256 (32-byte digest) retains strong post-quantum preimage resistance and collision resistance at scale.
- **PQ Migration:** Asymmetric Ed25519 signatures are **not** post-quantum safe long-term, and current NIST PQ signatures (e.g., ML-DSA-44 ≈ 2.4 KB) do not fit a single 175-byte BLE/LoRa frame. `CryptoActor` isolates verification behind a `version`-keyed `SignatureVerifier` boundary so a future `version = 0x02` (chunked PQ framing on high-bandwidth links or next-gen radios) upgrades cleanly without changing the other actors.

---

## 6. BLE Transport Contract (`v0.1`)

- **Service UUID:** `E11E0001-5AFE-4B1D-9A01-000000000001`
- **Packet Characteristic (Write + Notify):** `E11E0002-5AFE-4B1D-9A01-000000000001`
- **Known OS Constraint:** Backgrounded iOS peripherals move advertised Service UUIDs into Apple’s overflow area, limiting passive discovery from Android. Cross-platform discovery behaviour must be documented from real hardware tests rather than assumed.

---

## 7. PoC Acceptance Tests (Honest Benchmarks)

1. **7-Day Background Pulse Soak:** Measure actual daily wakeups on locked iOS vs. Android (including untouched app state).
2. **3-Hop Store-and-Forward:** `A` (offline) → `B` (offline) → `A` leaves → `B` moves to `C` (online) → backend confirms `A`'s exact `ref_hash`.
3. **Deduplication & Storm Test:** 3 phones co-located, 10 simultaneous beacons; verify zero infinite loops and clean `TTL_EXHAUSTED` termination.
4. **Tampered Alert Rejection:** Flip 1 byte in a signed `0x01` alert; verify every phone drops it with `INVALID_SIGNATURE` and never forwards it.
5. **Battery Drain Benchmark:** 4 hours screen-off in `DORMANT`, `ARMED`, and `ACTIVE` (`LOW_POWER_RELAY`); record `% battery / hour`.
