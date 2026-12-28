import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import kotlin.math.min
import kotlin.random.Random

data class PulseSnapshot(
    val installHash: String,
    val sdkVersion: String,
    val os: String,
    val state: RelayState,
    val btAuthorized: Boolean,
    val bgRestricted: Boolean,
    val lowPowerMode: Boolean,
    val cryptoSelfTest: String
)

class UplinkActor(
    scope: CoroutineScope,
    private val baseUrl: String,
    private val store: StoreActor,
    private val audit: AuditSink
) {
    private sealed interface Cmd {
        data class RunPulseIfDue(val snap: PulseSnapshot) : Cmd
        data class FlushQueue(val limit: Int) : Cmd
    }

    private val mailbox = Channel<Cmd>(capacity = 32)
    private val minPulseIntervalMs = 4L * 60 * 60 * 1000 // ~6x/day target
    private val zeroRef = "0".repeat(64)

    private var lastPulseMs: Long? = null
    private var pulseFailures = 0
    private var nextPulseAllowedMs = 0L
    private var flushFailures = 0
    private var nextFlushAllowedMs = 0L

    init {
        scope.launch {
            for (cmd in mailbox) {
                when (cmd) {
                    is Cmd.RunPulseIfDue -> runPulseInternal(cmd.snap)
                    is Cmd.FlushQueue -> flushInternal(cmd.limit)
                }
            }
        }
    }

    /** Called by WorkManager (~4h periodic work). */
    fun requestPulse(snap: PulseSnapshot) { mailbox.trySend(Cmd.RunPulseIfDue(snap)) }

    /** Called when connectivity returns or periodically in ACTIVE Gateway Mode. */
    fun requestFlush(limit: Int = 10) { mailbox.trySend(Cmd.FlushQueue(limit)) }

    private fun backoffMs(attempt: Int, baseMs: Long, maxMs: Long): Long {
        val exp = min(baseMs * (1L shl min(attempt, 6)), maxMs)
        return (exp * Random.nextDouble(0.5, 1.0)).toLong()
    }

    private suspend fun runPulseInternal(snap: PulseSnapshot) {
        val now = System.currentTimeMillis()
        if (snap.state == RelayState.ACTIVE) {
            audit.record(AuditEvent(now, "UplinkActor", "SKIPPED", "PULSE_PAUSED_IN_ACTIVE", zeroRef, "RESERVE_LINK_FOR_SOS"))
            return
        }
        if (now < nextPulseAllowedMs) return
        val last = lastPulseMs
        if (last != null && now - last < minPulseIntervalMs) return

        val body = JSONObject().apply {
            put("install_hash", snap.installHash)
            put("sdk_version", snap.sdkVersion)
            put("os", snap.os)
            put("state", snap.state.name)
            put("bt_authorized", snap.btAuthorized)
            put("bg_restricted", snap.bgRestricted)
            put("low_power_mode", snap.lowPowerMode)
            put("crypto_self_test", snap.cryptoSelfTest)
            if (last != null) put("last_pulse_gap_mins", ((now - last) / 60_000L).toInt())
        }

        if (postJson("/pulse", body.toString())) {
            lastPulseMs = now
            pulseFailures = 0
            nextPulseAllowedMs = now + minPulseIntervalMs
            audit.record(AuditEvent(now, "UplinkActor", "SENT", "PULSE_OK", zeroRef, "NEXT_DUE_4H"))
        } else {
            pulseFailures += 1
            val wait = backoffMs(pulseFailures, 300_000L, minPulseIntervalMs)
            nextPulseAllowedMs = now + wait
            audit.record(AuditEvent(now, "UplinkActor", "DEFERRED", "PULSE_FAILED_BACKOFF", zeroRef, "RETRY_AFTER_${wait / 1000}S"))
        }
    }

    private suspend fun flushInternal(limit: Int) {
        val now = System.currentTimeMillis()
        if (now < nextFlushAllowedMs) return

        val batch = store.peekBatch(limit)
        if (batch.isEmpty()) return

        var failed = false
        for (pkt in batch) {
            val hex = pkt.rawBytes.joinToString("") { "%02x".format(it) }
            val payload = JSONObject().put("raw_hex", hex).toString()
            if (postJson("/sos-upload", payload)) {
                store.ack(pkt.refHash)
                audit.record(AuditEvent(System.currentTimeMillis(), "UplinkActor", "UPLOADED", "GATEWAY_HANDOFF_OK", pkt.refHash, "REMOVED_FROM_QUEUE"))
            } else {
                failed = true
                audit.record(AuditEvent(System.currentTimeMillis(), "UplinkActor", "DEFERRED", "GATEWAY_HANDOFF_FAILED", pkt.refHash, "RETAIN_IN_QUEUE_RETRY"))
                break
            }
        }

        if (failed) {
            flushFailures += 1
            nextFlushAllowedMs = System.currentTimeMillis() + backoffMs(flushFailures, 15_000L, 900_000L)
        } else {
            flushFailures = 0
            nextFlushAllowedMs = 0L
        }
    }

    private suspend fun postJson(path: String, jsonBody: String): Boolean = withContext(Dispatchers.IO) {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL("$baseUrl$path").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 5000
                readTimeout = 5000
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
            if (conn.responseCode !in 200..299) return@withContext false
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            JSONObject(text).optBoolean("ok", false)
        } catch (_: Exception) {
            false
        } finally {
            conn?.disconnect()
        }
    }
}
