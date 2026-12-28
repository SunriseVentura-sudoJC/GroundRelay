import CryptoKit
import Foundation

public enum WireSpec {
    static let version: UInt8 = 0x01
    static let headerLen = 21
    static let sigLen = 64
    static let maxPayloadLen = 90
    static let minFrameLen = headerLen + sigLen                 // 85 B
    static let maxFrameLen = headerLen + maxPayloadLen + sigLen // 175 B
}

public enum MsgType: UInt8, Sendable {
    case officialAlert = 0x01
    case sosBeacon = 0x02
    case ack = 0x03
    case preAlertTrigger = 0x04
}

public enum Priority: UInt8, Sendable {
    case routine = 0, high = 1, lifeSafety = 2
}

public enum TrustState: Sendable {
    case unverifiedPeer, agencyVerified
}

public struct Packet: Sendable {
    public let version: UInt8
    public let msgType: MsgType
    public let ttl: UInt8
    public let priority: Priority
    public let msgId: Data       // 8 B
    public let timestamp: UInt32
    public let senderHint: Data  // 4 B
    public let payload: Data     // <= 90 B
    public let signature: Data   // 64 B

    /// Immutable slice — explicitly excludes mutable hop-counter `ttl`.
    public func signedBytes() -> Data {
        var out = Data(capacity: 20 + payload.count)
        out.append(version)
        out.append(msgType.rawValue)
        out.append(priority.rawValue)
        out.append(msgId)
        out.append(UInt8((timestamp >> 24) & 0xFF))
        out.append(UInt8((timestamp >> 16) & 0xFF))
        out.append(UInt8((timestamp >> 8) & 0xFF))
        out.append(UInt8(timestamp & 0xFF))
        out.append(senderHint)
        out.append(UInt8(payload.count))
        out.append(payload)
        return out
    }

    /// Full 32-byte (256-bit) SHA-256 hex digest (64 chars).
    public func refHash() -> String {
        PacketCodec.sha256Hex(signedBytes())
    }
}

public enum PacketCodec {
    public static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Fail-closed decoder: returns (Packet?, AuditEvent?) and never crashes on bad bytes.
    public static func decode(_ raw: Data, actor: String = "TransportActor") -> (Packet?, AuditEvent?) {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let ref = sha256Hex(raw)
        let bytes = [UInt8](raw) // safe 0-based indexing on any Data slice

        guard bytes.count >= WireSpec.minFrameLen else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "FRAME_TOO_SHORT", refHash: ref, followUp: "DISCARD_FRAME"))
        }
        guard bytes.count <= WireSpec.maxFrameLen else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "FRAME_TOO_LONG", refHash: ref, followUp: "DISCARD_FRAME"))
        }
        guard bytes[0] == WireSpec.version else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "UNSUPPORTED_VERSION", refHash: ref, followUp: "CHECK_SDK_UPDATE"))
        }
        guard let msgType = MsgType(rawValue: bytes[1]) else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "UNKNOWN_MSG_TYPE", refHash: ref, followUp: "DISCARD_FRAME"))
        }
        guard let priority = Priority(rawValue: bytes[3]) else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "INVALID_PRIORITY", refHash: ref, followUp: "DISCARD_FRAME"))
        }

        let pLen = Int(bytes[20])
        guard pLen <= WireSpec.maxPayloadLen else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "PAYLOAD_OVER_LIMIT", refHash: ref, followUp: "DISCARD_FRAME"))
        }
        guard bytes.count == WireSpec.headerLen + pLen + WireSpec.sigLen else {
            return (nil, AuditEvent(tsMs: now, actor: actor, outcome: "REJECTED",
                                    reasonCode: "LENGTH_MISMATCH", refHash: ref, followUp: "CHECK_BLE_FRAMING"))
        }

        let ts = (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16)
               | (UInt32(bytes[14]) << 8)  |  UInt32(bytes[15])

        let pkt = Packet(
            version: bytes[0],
            msgType: msgType,
            ttl: bytes[2],
            priority: priority,
            msgId: Data(bytes[4..<12]),
            timestamp: ts,
            senderHint: Data(bytes[16..<20]),
            payload: Data(bytes[21..<(21 + pLen)]),
            signature: Data(bytes[(21 + pLen)...])
        )
        return (pkt, nil)
    }
}

// MARK: - CryptoActor (Single Trust Boundary, Versioned for Future PQ Upgrade)
public actor CryptoActor {
    private let agencyPubV1: Curve25519.Signing.PublicKey
    private let audit: AuditSink

    public init(rawEd25519PubKey: Data, audit: AuditSink) throws {
        self.agencyPubV1 = try Curve25519.Signing.PublicKey(rawRepresentation: rawEd25519PubKey)
        self.audit = audit
    }

    public func verify(_ pkt: Packet) async -> TrustState? {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let ref = pkt.refHash()

        guard pkt.msgType == .officialAlert || pkt.msgType == .preAlertTrigger else {
            await audit.record(.init(tsMs: now, actor: "CryptoActor", outcome: "ACCEPTED",
                                     reasonCode: "UNVERIFIED_PEER_PACKET", refHash: ref,
                                     followUp: "PERSIST_AS_UNVERIFIED"))
            return .unverifiedPeer
        }

        let valid = agencyPubV1.isValidSignature(pkt.signature, for: pkt.signedBytes())
        if valid {
            await audit.record(.init(tsMs: now, actor: "CryptoActor", outcome: "VERIFIED",
                                     reasonCode: "AGENCY_SIG_OK", refHash: ref, followUp: "PERSIST_AND_ROUTE"))
            return .agencyVerified
        }

        await audit.record(.init(tsMs: now, actor: "CryptoActor", outcome: "REJECTED",
                                 reasonCode: "INVALID_SIGNATURE", refHash: ref,
                                 followUp: "DROP_AND_CHECK_KEY_EPOCH"))
        return nil
    }
}
