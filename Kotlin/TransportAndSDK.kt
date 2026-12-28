import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

enum class DutyCycle { OFF, LOW_POWER_RELAY, BURST }

/** Pluggable radio boundary: BLE today, Wi-Fi Aware / HaLow / LoRa tomorrow. */
interface RelayRadio {
    suspend fun setDutyCycle(mode: DutyCycle)
    suspend fun broadcast(rawBytes: ByteArray): Boolean
}

class TransportActor(
    scope: CoroutineScope,
    private val radio: RelayRadio,
    private val audit: AuditSink
) {
    private sealed interface Cmd {
        data class SetMode(val mode: DutyCycle) : Cmd
        data class Transmit(val rawBytes: ByteArray, val refHash: String) : Cmd
    }

    private val mailbox = Channel<Cmd>(capacity = 64)
    private var currentMode = DutyCycle.OFF
    private val zeroRef = "0".repeat(64)

    init {
        scope.launch {
            for (cmd in mailbox) {
                when (cmd) {
                    is Cmd.SetMode -> {
                        currentMode = cmd.mode
                        radio.setDutyCycle(cmd.mode)
                        audit.record(AuditEvent(System.currentTimeMillis(), "TransportActor",
                            "MODE_SET", "DUTY_${cmd.mode.name}", zeroRef, "NONE"))
                    }
                    is Cmd.Transmit -> {
                        if (currentMode == DutyCycle.OFF) {
                            audit.record(AuditEvent(System.currentTimeMillis(), "TransportActor",
                                "DEFERRED", "RADIO_OFF", cmd.refHash, "AWAIT_ACTIVE_STATE"))
                        } else if (!radio.broadcast(cmd.rawBytes)) {
                            audit.record(AuditEvent(System.currentTimeMillis(), "TransportActor",
                                "DEFERRED", "RADIO_TX_FAILED", cmd.refHash, "RETRY_ON_NEXT_WINDOW"))
                        }
                    }
                }
            }
        }
    }

    fun setMode(mode: DutyCycle) { mailbox.trySend(Cmd.SetMode(mode)) }
    fun transmit(rawBytes: ByteArray, refHash: String) { mailbox.trySend(Cmd.Transmit(rawBytes, refHash)) }
}

/** Top-level coordinator with SupervisorJob so one fault never kills the other actors. */
class EmergencyRelaySDK(
    baseUrl: String,
    verifier: SignatureVerifier,
    radio: RelayRadio
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    val audit = AuditSink(scope, capacity = 512)
    val store = StoreActor(scope, audit, maxQueue = 256, maxSeen = 2048)
    val state = StateActor(scope, audit)
    val crypto = CryptoActor(scope, verifier, audit)
    val uplink = UplinkActor(scope, baseUrl, store, audit)
    val transport = TransportActor(scope, radio, audit)

    /** Single entry point whenever raw bytes arrive from BLE (or any future radio). */
    fun onRawFrameReceived(raw: ByteArray) {
        scope.launch {
            val (pkt, decodeErr) = PacketCodec.decode(raw)
            if (decodeErr != null) { audit.record(decodeErr); return@launch }
            if (pkt == null) return@launch

            val trust = crypto.verify(pkt) ?: return@launch // drops forged alerts

            if (trust == TrustState.AGENCY_VERIFIED && pkt.msgType == MsgType.PRE_ALERT_TRIGGER) {
                val newState = state.handle(StateTrigger.VerifiedBeaconWake(pkt.refHash()))
                if (newState == RelayState.ACTIVE) transport.setMode(DutyCycle.LOW_POWER_RELAY)
            }

            val item = QueuedPacket(
                msgIdHex = pkt.msgId.joinToString("") { "%02x".format(it) },
                refHash = pkt.refHash(),
                priority = pkt.priority.code.toInt(),
                rawBytes = raw
            )
            if (!store.acceptIfNew(item)) return@launch

            // Forward if TTL remains (mutates only byte index 2; signature stays valid!)
            if (pkt.ttl > 0) {
                val nextRaw = raw.copyOf()
                nextRaw[2] = (pkt.ttl - 1).toByte()
                transport.transmit(nextRaw, pkt.refHash())
            }

            // Immediately attempt gateway handoff if connectivity exists
            uplink.requestFlush()
        }
    }
}
