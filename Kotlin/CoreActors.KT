import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch

enum class RelayState { DORMANT, ARMED, ACTIVE }

sealed interface StateTrigger {
    val refHash: String
    data class BackendPreAlert(override val refHash: String) : StateTrigger
    data class ManualActivate(override val refHash: String) : StateTrigger
    data class VerifiedBeaconWake(override val refHash: String) : StateTrigger
    data class AllClear(val agencyVerified: Boolean, override val refHash: String) : StateTrigger
    data class ManualReset(override val refHash: String) : StateTrigger
}

data class QueuedPacket(
    val msgIdHex: String,
    val refHash: String,
    val priority: Int,        // 0 = routine, 1 = high, 2 = life_safety
    val rawBytes: ByteArray
)

// --- StateActor (The Brain) ---
class StateActor(
    scope: CoroutineScope,
    private val audit: AuditSink
) {
    private data class Request(val trigger: StateTrigger, val reply: CompletableDeferred<RelayState>)
    private val mailbox = Channel<Request>(capacity = 64)
    private var state = RelayState.DORMANT

    init {
        scope.launch {
            for (req in mailbox) {
                req.reply.complete(process(req.trigger))
            }
        }
    }

    suspend fun handle(trigger: StateTrigger): RelayState {
        val reply = CompletableDeferred<RelayState>()
        mailbox.send(Request(trigger, reply))
        return reply.await()
    }

    private fun process(trigger: StateTrigger): RelayState {
        val now = System.currentTimeMillis()
        when (trigger) {
            is StateTrigger.BackendPreAlert -> if (state == RelayState.DORMANT) {
                state = RelayState.ARMED
                audit.record(AuditEvent(now, "StateActor", "TRANSITION", "DORMANT_TO_ARMED", trigger.refHash, "PREWARM_CACHE"))
            }
            is StateTrigger.ManualActivate, is StateTrigger.VerifiedBeaconWake -> if (state != RelayState.ACTIVE) {
                val prev = state.name
                state = RelayState.ACTIVE
                audit.record(AuditEvent(now, "StateActor", "TRANSITION", "${prev}_TO_ACTIVE", trigger.refHash, "ENABLE_RELAY"))
            }
            is StateTrigger.AllClear -> if (state != RelayState.DORMANT) {
                if (trigger.agencyVerified) {
                    state = RelayState.DORMANT
                    audit.record(AuditEvent(now, "StateActor", "TRANSITION", "VERIFIED_ALL_CLEAR", trigger.refHash, "STOP_RELAY"))
                } else {
                    audit.record(AuditEvent(now, "StateActor", "REJECTED", "UNVERIFIED_ALL_CLEAR", trigger.refHash, "HOLD_STATE"))
                }
            }
            is StateTrigger.ManualReset -> {
                state = RelayState.DORMANT
                audit.record(AuditEvent(now, "StateActor", "TRANSITION", "MANUAL_RESET", trigger.refHash, "STOP_RELAY"))
            }
        }
        return state
    }
}

// --- StoreActor (The Vault — LinkedHashMap gives built-in O(1) FIFO eviction) ---
class StoreActor(
    scope: CoroutineScope,
    private val audit: AuditSink,
    private val maxQueue: Int = 256,
    private val maxSeen: Int = 2048
) {
    private sealed interface Cmd {
        data class Accept(val pkt: QueuedPacket, val reply: CompletableDeferred<Boolean>) : Cmd
        data class Peek(val limit: Int, val reply: CompletableDeferred<List<QueuedPacket>>) : Cmd
        data class Ack(val refHash: String) : Cmd
    }

    private val mailbox = Channel<Cmd>(capacity = 128)
    private val queue = ArrayList<QueuedPacket>(maxQueue)

    // Standard-library O(1) bounded FIFO map: oldest entry auto-evicts past maxSeen
    private val seenIds = object : LinkedHashMap<String, Boolean>(maxSeen, 0.75f, false) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>): Boolean =
            size > maxSeen
    }

    init {
        scope.launch {
            for (cmd in mailbox) {
                when (cmd) {
                    is Cmd.Accept -> cmd.reply.complete(acceptInternal(cmd.pkt))
                    is Cmd.Peek -> cmd.reply.complete(
                        queue.sortedByDescending { it.priority }.take(cmd.limit)
                    )
                    is Cmd.Ack -> queue.removeAll { it.refHash == cmd.refHash }
                }
            }
        }
    }

    suspend fun acceptIfNew(pkt: QueuedPacket): Boolean {
        val reply = CompletableDeferred<Boolean>()
        mailbox.send(Cmd.Accept(pkt, reply))
        return reply.await()
    }

    suspend fun peekBatch(limit: Int = 10): List<QueuedPacket> {
        val reply = CompletableDeferred<List<QueuedPacket>>()
        mailbox.send(Cmd.Peek(limit, reply))
        return reply.await()
    }

    fun ack(refHash: String) { mailbox.trySend(Cmd.Ack(refHash)) }

    private fun acceptInternal(pkt: QueuedPacket): Boolean {
        val now = System.currentTimeMillis()
        if (seenIds.containsKey(pkt.msgIdHex)) {
            audit.record(AuditEvent(now, "StoreActor", "DROPPED", "DUPLICATE_MSG_ID", pkt.refHash, "NONE"))
            return false
        }

        if (queue.size >= maxQueue) {
            val victimIdx = queue.indices.minByOrNull { queue[it].priority }
            if (victimIdx != null && pkt.priority >= queue[victimIdx].priority) {
                val victim = queue.removeAt(victimIdx)
                audit.record(AuditEvent(now, "StoreActor", "EVICTED", "BOUNDED_QUEUE_SHED", victim.refHash, "REPLACED_BY_PRIORITY_${pkt.priority}"))
            } else {
                audit.record(AuditEvent(now, "StoreActor", "DROPPED", "QUEUE_FULL_PROTECTED", pkt.refHash, "RETRY_WHEN_UPLINK_OPENS"))
                return false
            }
        }

        seenIds[pkt.msgIdHex] = true
        queue.add(pkt)
        audit.record(AuditEvent(now, "StoreActor", "PERSISTED", "STORED_PRIORITY_${pkt.priority}", pkt.refHash, "READY_FOR_RELAY_OR_UPLINK"))
        return true
    }
}
