import Foundation

public enum RelayState: String, Sendable {
    case dormant, armed, active
}

public enum StateTrigger: Sendable {
    case backendPreAlert(refHash: String)
    case manualActivate(refHash: String)
    case verifiedBeaconWake(refHash: String)
    case allClear(agencyVerified: Bool, refHash: String)
    case manualReset(refHash: String)
}

public struct QueuedPacket: Sendable {
    public let msgIdHex: String
    public let refHash: String      // immutable SHA-256[:8] truth reference
    public let priority: Int        // 0 = routine, 1 = high, 2 = life_safety
    public let rawBytes: Data
}

// MARK: - StateActor (The Brain)
public actor StateActor {
    private(set) var state: RelayState = .dormant
    private let audit: AuditSink

    public init(audit: AuditSink) { self.audit = audit }

    public func handle(_ trigger: StateTrigger) async -> RelayState {
        let now = Int64(Date().timeIntervalSince1970 * 1000)

        switch (state, trigger) {
        case (.dormant, .backendPreAlert(let ref)):
            state = .armed
            await audit.record(.init(tsMs: now, actor: "StateActor", outcome: "TRANSITION",
                                     reasonCode: "DORMANT_TO_ARMED", refHash: ref, followUp: "PREWARM_CACHE"))

        case (.dormant, .manualActivate(let ref)),
             (.armed, .manualActivate(let ref)),
             (.armed, .verifiedBeaconWake(let ref)):
            let prev = state.rawValue.uppercased()
            state = .active
            await audit.record(.init(tsMs: now, actor: "StateActor", outcome: "TRANSITION",
                                     reasonCode: "\(prev)_TO_ACTIVE", refHash: ref, followUp: "ENABLE_RELAY"))

        // Safety invariant: only agency-verified ALL_CLEAR (or manual user reset) may stand down
        case (.active, .allClear(true, let ref)),
             (.armed, .allClear(true, let ref)):
            state = .dormant
            await audit.record(.init(tsMs: now, actor: "StateActor", outcome: "TRANSITION",
                                     reasonCode: "VERIFIED_ALL_CLEAR", refHash: ref, followUp: "STOP_RELAY"))

        case (.active, .allClear(false, let ref)),
             (.armed, .allClear(false, let ref)):
            await audit.record(.init(tsMs: now, actor: "StateActor", outcome: "REJECTED",
                                     reasonCode: "UNVERIFIED_ALL_CLEAR", refHash: ref, followUp: "HOLD_STATE"))

        case (_, .manualReset(let ref)):
            state = .dormant
            await audit.record(.init(tsMs: now, actor: "StateActor", outcome: "TRANSITION",
                                     reasonCode: "MANUAL_RESET", refHash: ref, followUp: "STOP_RELAY"))

        default:
            // Already in target state or non-applicable transition — recorded neutrally
            await audit.record(.init(tsMs: now, actor: "StateActor", outcome: "NOOP",
                                     reasonCode: "STATE_UNCHANGED_\(state.rawValue.uppercased())",
                                     refHash: "0000000000000000", followUp: "NONE"))
        }
        return state
    }
}

// MARK: - StoreActor (The Vault — strict O(1) bounded dedupe + priority shedding)
public actor StoreActor {
    private let maxQueue: Int
    private let maxSeen: Int
    private let audit: AuditSink

    // Fixed-size FIFO ring + Set = strict O(1) lookup, insert & eviction, zero unbounded growth
    private var seenSet: Set<String> = []
    private var seenRing: [String?]
    private var seenCursor = 0

    // Bounded queue (for PoC <= 512 items; split into 3 deques for strict O(1) on massive hubs)
    private var queue: [QueuedPacket] = []

    public init(maxQueue: Int = 256, maxSeen: Int = 2048, audit: AuditSink) {
        self.maxQueue = maxQueue
        self.maxSeen = maxSeen
        self.seenRing = Array(repeating: nil, count: maxSeen)
        self.audit = audit
    }

    public func acceptIfNew(_ pkt: QueuedPacket) async -> Bool {
        let now = Int64(Date().timeIntervalSince1970 * 1000)

        guard !seenSet.contains(pkt.msgIdHex) else {
            await audit.record(.init(tsMs: now, actor: "StoreActor", outcome: "DROPPED",
                                     reasonCode: "DUPLICATE_MSG_ID", refHash: pkt.refHash, followUp: "NONE"))
            return false
        }

        // Priority-aware shedding if full
        if queue.count >= maxQueue {
            if let victimIdx = queue.enumerated().min(by: { $0.element.priority < $1.element.priority })?.offset,
               pkt.priority >= queue[victimIdx].priority {
                let victim = queue.remove(at: victimIdx)
                await audit.record(.init(tsMs: now, actor: "StoreActor", outcome: "EVICTED",
                                         reasonCode: "BOUNDED_QUEUE_SHED", refHash: victim.refHash,
                                         followUp: "REPLACED_BY_PRIORITY_\(pkt.priority)"))
            } else {
                await audit.record(.init(tsMs: now, actor: "StoreActor", outcome: "DROPPED",
                                         reasonCode: "QUEUE_FULL_PROTECTED", refHash: pkt.refHash,
                                         followUp: "RETRY_WHEN_UPLINK_OPENS"))
                return false
            }
        }

        // Record msgId in fixed ring
        if let oldest = seenRing[seenCursor] { seenSet.remove(oldest) }
        seenRing[seenCursor] = pkt.msgIdHex
        seenSet.insert(pkt.msgIdHex)
        seenCursor = (seenCursor + 1) % maxSeen

        queue.append(pkt)
        await audit.record(.init(tsMs: now, actor: "StoreActor", outcome: "PERSISTED",
                                 reasonCode: "STORED_PRIORITY_\(pkt.priority)", refHash: pkt.refHash,
                                 followUp: "READY_FOR_RELAY_OR_UPLINK"))
        return true
    }

    public func peekBatch(limit: Int = 10) -> [QueuedPacket] {
        // Highest priority first, then oldest
        Array(queue.sorted { $0.priority > $1.priority }.prefix(limit))
    }

    public func ack(refHash: String) {
        queue.removeAll { $0.refHash == refHash }
    }
}
