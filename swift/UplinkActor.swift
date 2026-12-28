import Foundation

public struct PulseSnapshot: Sendable {
    public let installHash: String
    public let sdkVersion: String
    public let os: String
    public let state: RelayState
    public let btAuthorized: Bool
    public let bgRestricted: Bool
    public let lowPowerMode: Bool
    public let cryptoSelfTest: String
}

public actor UplinkActor {
    private let baseURL: URL
    private let store: StoreActor
    private let audit: AuditSink
    private let session: URLSession

    private var lastPulseMs: Int64?
    private var pulseFailures = 0
    private var nextPulseAllowedMs: Int64 = 0
    private var flushFailures = 0
    private var nextFlushAllowedMs: Int64 = 0

    private let minPulseIntervalMs: Int64 = 4 * 60 * 60 * 1000 // ~6x/day target (best-effort)

    public init(baseURL: URL, store: StoreActor, audit: AuditSink) {
        self.baseURL = baseURL
        self.store = store
        self.audit = audit
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 5
        self.session = URLSession(configuration: cfg)
    }

    /// Jittered exponential backoff: prevents synchronized reconnect storms on surviving towers.
    private func backoffMs(attempt: Int, baseMs: Int64, maxMs: Int64) -> Int64 {
        let shift = min(attempt, 6)
        let exp = min(baseMs * Int64(1 << shift), maxMs)
        let jitter = Double.random(in: 0.5...1.0)
        return Int64(Double(exp) * jitter)
    }

    private func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    /// Called by BGAppRefreshTask (best-effort ~4h). Skipped automatically during ACTIVE emergencies.
    public func runPulseIfDue(_ snap: PulseSnapshot) async {
        let now = nowMs()
        guard snap.state != .active else {
            await audit.record(.init(tsMs: now, actor: "UplinkActor", outcome: "SKIPPED",
                                     reasonCode: "PULSE_PAUSED_IN_ACTIVE", refHash: String(repeating: "0", count: 64),
                                     followUp: "RESERVE_LINK_FOR_SOS"))
            return
        }
        guard now >= nextPulseAllowedMs else { return }
        if let last = lastPulseMs, now - last < minPulseIntervalMs { return }

        let gapMins = lastPulseMs.map { Int((now - $0) / 60_000) }
        var body: [String: Any] = [
            "install_hash": snap.installHash,
            "sdk_version": snap.sdkVersion,
            "os": snap.os,
            "state": snap.state.rawValue.uppercased(),
            "bt_authorized": snap.btAuthorized,
            "bg_restricted": snap.bgRestricted,
            "low_power_mode": snap.lowPowerMode,
            "crypto_self_test": snap.cryptoSelfTest
        ]
        if let gap = gapMins { body["last_pulse_gap_mins"] = gap }

        let ok = await postJSON(path: "/pulse", body: body)
        if ok {
            lastPulseMs = now
            pulseFailures = 0
            nextPulseAllowedMs = now + minPulseIntervalMs
            await audit.record(.init(tsMs: now, actor: "UplinkActor", outcome: "SENT",
                                     reasonCode: "PULSE_OK", refHash: String(repeating: "0", count: 64),
                                     followUp: "NEXT_DUE_4H"))
        } else {
            pulseFailures += 1
            let wait = backoffMs(attempt: pulseFailures, baseMs: 300_000, maxMs: minPulseIntervalMs)
            nextPulseAllowedMs = now + wait
            await audit.record(.init(tsMs: now, actor: "UplinkActor", outcome: "DEFERRED",
                                     reasonCode: "PULSE_FAILED_BACKOFF", refHash: String(repeating: "0", count: 64),
                                     followUp: "RETRY_AFTER_\(wait / 1000)S"))
        }
    }

    /// Gateway Mode: flushes highest-priority queued beacons upstream when cell/satellite appears.
    public func flushQueueIfReady(limit: Int = 10) async {
        let now = nowMs()
        guard now >= nextFlushAllowedMs else { return }

        let batch = await store.peekBatch(limit: limit)
        guard !batch.isEmpty else { return }

        var anyFailure = false
        for pkt in batch {
            let hex = pkt.rawBytes.map { String(format: "%02x", $0) }.joined()
            if await postJSON(path: "/sos-upload", body: ["raw_hex": hex]) {
                await store.ack(refHash: pkt.refHash)
                await audit.record(.init(tsMs: nowMs(), actor: "UplinkActor", outcome: "UPLOADED",
                                         reasonCode: "GATEWAY_HANDOFF_OK", refHash: pkt.refHash,
                                         followUp: "REMOVED_FROM_QUEUE"))
            } else {
                anyFailure = true
                await audit.record(.init(tsMs: nowMs(), actor: "UplinkActor", outcome: "DEFERRED",
                                         reasonCode: "GATEWAY_HANDOFF_FAILED", refHash: pkt.refHash,
                                         followUp: "RETAIN_IN_QUEUE_RETRY"))
                break // link is degraded; back off instead of burning battery on every item
            }
        }

        if anyFailure {
            flushFailures += 1
            nextFlushAllowedMs = nowMs() + backoffMs(attempt: flushFailures, baseMs: 15_000, maxMs: 900_000)
        } else {
            flushFailures = 0
            nextFlushAllowedMs = 0
        }
    }

    private func postJSON(path: String, body: [String: Any]) async -> Bool {
        guard let url = URL(string: path, relativeTo: baseURL),
              let data = try? JSONSerialization.data(withJSONObject: body) else { return false }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = data
        do {
            let (respData, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode) else { return false }
            let json = try? JSONSerialization.jsonObject(with: respData) as? [String: Any]
            return (json?["ok"] as? Bool) == true
        } catch {
            return false
        }
    }
}
