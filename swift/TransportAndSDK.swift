import Foundation

public enum BleContract {
    public static let serviceUUID = "E11E0001-5AFE-4B1D-9A01-000000000001"
    public static let packetCharUUID = "E11E0002-5AFE-4B1D-9A01-000000000001"
}

public enum DutyCycle: String, Sendable {
    case off, lowPowerRelay, burst
}

/// Pluggable radio boundary: BLE today, Wi-Fi Aware / HaLow / LoRa tomorrow.
public protocol RelayRadio: Sendable {
    func setDutyCycle(_ mode: DutyCycle) async
    func broadcast(_ rawBytes: Data) async -> Bool
}

public actor TransportActor {
    private let radio: RelayRadio
    private let audit: AuditSink
    private var currentMode: DutyCycle = .off

    public init(radio: RelayRadio, audit: AuditSink) {
        self.radio = radio
        self.audit = audit
    }

    public func setMode(_ mode: DutyCycle) async {
        currentMode = mode
        await radio.setDutyCycle(mode)
        await audit.record(.init(tsMs: Int64(Date().timeIntervalSince1970 * 1000),
                                 actor: "TransportActor", outcome: "MODE_SET",
                                 reasonCode: "DUTY_\(mode.rawValue.uppercased())",
                                 refHash: String(repeating: "0", count: 64), followUp: "NONE"))
    }

    public func transmit(_ rawBytes: Data, refHash: String) async {
        guard currentMode != .off else {
            await audit.record(.init(tsMs: Int64(Date().timeIntervalSince1970 * 1000),
                                     actor: "TransportActor", outcome: "DEFERRED",
                                     reasonCode: "RADIO_OFF", refHash: refHash, followUp: "AWAIT_ACTIVE_STATE"))
            return
        }
        let ok = await radio.broadcast(rawBytes)
        if !ok {
            await audit.record(.init(tsMs: Int64(Date().timeIntervalSince1970 * 1000),
                                     actor: "TransportActor", outcome: "DEFERRED",
                                     reasonCode: "RADIO_TX_FAILED", refHash: refHash, followUp: "RETRY_ON_NEXT_WINDOW"))
        }
    }
}

/// Top-level coordinator (Supervisor role) — wires every actor cleanly together.
public final class EmergencyRelaySDK: Sendable {
    public let audit: AuditSink
    public let state: StateActor
    public let store: StoreActor
    public let crypto: CryptoActor
    public let uplink: UplinkActor
    public let transport: TransportActor

    public init(baseURL: URL, agencyEd25519PubKey: Data, radio: RelayRadio) throws {
        let audit = AuditSink(capacity: 512)
        let store = StoreActor(maxQueue: 256, maxSeen: 2048, audit: audit)
        self.audit = audit
        self.store = store
        self.state = StateActor(audit: audit)
        self.crypto = try CryptoActor(rawEd25519PubKey: agencyEd25519PubKey, audit: audit)
        self.uplink = UplinkActor(baseURL: baseURL, store: store, audit: audit)
        self.transport = TransportActor(radio: radio, audit: audit)
    }

    /// Single entry point whenever raw bytes arrive from BLE (or any future radio).
    public func onRawFrameReceived(_ raw: Data) async {
        let (decoded, decodeErr) = PacketCodec.decode(raw)
        if let err = decodeErr { await audit.record(err); return }
        guard let pkt = decoded else { return }

        guard let trust = await crypto.verify(pkt) else { return } // drops forged alerts

        // Verified wake-up trigger can move ARMED -> ACTIVE even without cell towers
        if trust == .agencyVerified && pkt.msgType == .preAlertTrigger {
            let newState = await state.handle(.verifiedBeaconWake(refHash: pkt.refHash()))
            if newState == .active { await transport.setMode(.lowPowerRelay) }
        }

        let item = QueuedPacket(
            msgIdHex: pkt.msgId.map { String(format: "%02x", $0) }.joined(),
            refHash: pkt.refHash(),
            priority: Int(pkt.priority.rawValue),
            rawBytes: raw
        )
        guard await store.acceptIfNew(item) else { return }

        // Forward if TTL remains (mutates only byte index 2; signature stays valid!)
        if pkt.ttl > 0 {
            var nextRaw = [UInt8](raw)
            nextRaw[2] = pkt.ttl - 1
            await transport.transmit(Data(nextRaw), refHash: pkt.refHash())
        }

        // If device happens to have cell/Wi-Fi/satellite, immediately attempt gateway flush
        await uplink.flushQueueIfReady()
    }
}
