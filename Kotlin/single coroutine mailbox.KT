data class AuditEvent(
    val tsMs: Long,
    val actor: String,
    val outcome: String,
    val reasonCode: String,
    val refHash: String,   // SHA-256[:8] hex, zero PII
    val followUp: String
)

class AuditSink(
    scope: CoroutineScope,
    private val capacity: Int = 512
) {
    private val mailbox = Channel<AuditEvent>(capacity = 128, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    private val ring = ArrayDeque<AuditEvent>(capacity)

    init {
        scope.launch {
            for (event in mailbox) {
                if (ring.size >= capacity) ring.removeFirst()
                ring.addLast(event)
            }
        }
    }

    fun record(event: AuditEvent) { mailbox.trySend(event) } // non-blocking for radio actors
}
