package com.ikar.assistant.security

import java.net.InetAddress
import java.util.LinkedHashMap

/**
 * Bounded, TTL-aware DNS answer cache used only for passive domain/IP correlation.
 * It never resolves names itself and refuses ambiguous shared-IP mappings.
 */
internal object IkarDnsHostnameCache {
    private const val MAX_IPS = 2048
    private data class HostEntry(val host: String, val expiresAt: Long)
    private val byIp = LinkedHashMap<String, MutableMap<String, Long>>(64, 0.75f, true)

    @Synchronized
    fun recordDnsResponse(packet: ByteArray, nowMillis: Long = System.currentTimeMillis()) {
        val answers = DnsResponseParser.parse(packet) ?: return
        answers.forEach { answer ->
            val address = runCatching { InetAddress.getByAddress(answer.address).hostAddress }.getOrNull()
                ?: return@forEach
            val host = normalize(answer.host) ?: return@forEach
            val ttlMillis = (answer.ttlSeconds.coerceIn(1L, 86_400L) * 1000L)
            val hosts = byIp.getOrPut(address) { LinkedHashMap() }
            hosts[host] = nowMillis + ttlMillis
        }
        prune(nowMillis)
    }

    @Synchronized
    fun hostForIp(rawIp: String, nowMillis: Long = System.currentTimeMillis()): String? {
        prune(nowMillis)
        val hosts = byIp[rawIp] ?: return null
        // An IP shared by several domains is ambiguous; do not guess and risk
        // blocking unrelated services hosted on the same CDN address.
        return hosts.keys.singleOrNull()
    }

    @Synchronized
    fun clear() = byIp.clear()

    private fun prune(now: Long) {
        val iterator = byIp.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            entry.value.entries.removeAll { it.value <= now }
            if (entry.value.isEmpty()) iterator.remove()
        }
        while (byIp.size > MAX_IPS) {
            val first = byIp.entries.iterator()
            if (first.hasNext()) { first.next(); first.remove() } else break
        }
    }

    private fun normalize(value: String): String? = runCatching {
        val host = java.net.IDN.toASCII(value.trim().trimEnd('.'), java.net.IDN.USE_STD3_ASCII_RULES)
            .lowercase()
        host.takeIf { it.isNotBlank() && it.length <= 253 && it.contains('.') }
    }.getOrNull()

    internal data class Answer(val host: String, val address: ByteArray, val ttlSeconds: Long)

    /** Minimal bounded DNS response parser for A/AAAA answers; ignores malformed packets. */
    internal object DnsResponseParser {
        fun parse(packet: ByteArray): List<Answer>? {
            if (packet.size < 12 || packet.size > 65_535) return null
            val flags = u16(packet, 2)
            if ((flags and 0x8000) == 0 || (flags and 0x000f) != 0) return null
            val questions = u16(packet, 4)
            val answerCount = u16(packet, 6)
            if (questions !in 1..32 || answerCount !in 1..512) return null
            var offset = 12
            repeat(questions) {
                val name = readName(packet, offset) ?: return null
                offset = name.second
                if (offset + 4 > packet.size) return null
                offset += 4
            }
            val raw = mutableListOf<Answer>()
            val cnames = mutableMapOf<String, String>()
            repeat(answerCount) {
                val name = readName(packet, offset) ?: return null
                val owner = name.first
                offset = name.second
                if (offset + 10 > packet.size) return null
                val type = u16(packet, offset)
                val klass = u16(packet, offset + 2)
                val ttl = u32(packet, offset + 4)
                val length = u16(packet, offset + 8)
                offset += 10
                if (length > packet.size - offset) return null
                if (klass == 1 && type == 1 && length == 4) {
                    raw += Answer(owner, packet.copyOfRange(offset, offset + 4), ttl)
                } else if (klass == 1 && type == 28 && length == 16) {
                    raw += Answer(owner, packet.copyOfRange(offset, offset + 16), ttl)
                } else if (klass == 1 && type == 5) {
                    val target = readName(packet, offset)?.first
                    if (target != null) cnames[owner] = target
                }
                offset += length
            }
            if (raw.isEmpty()) return emptyList()
            val expanded = raw.toMutableList()
            // Propagate canonical A/AAAA answers to aliases present in the same response.
            cnames.forEach { (alias, target) ->
                raw.filter { it.host == target }.forEach { expanded += it.copy(host = alias) }
            }
            return expanded
        }

        private fun readName(data: ByteArray, start: Int): Pair<String, Int>? {
            if (start !in data.indices) return null
            val labels = mutableListOf<String>()
            var cursor = start
            var next = -1
            var jumps = 0
            while (cursor < data.size) {
                val length = data[cursor].toInt() and 0xff
                if (length == 0) {
                    cursor++
                    return (labels.joinToString(".") to if (next >= 0) next else cursor)
                }
                if ((length and 0xc0) == 0xc0) {
                    if (cursor + 1 >= data.size || jumps++ > 16) return null
                    val pointer = ((length and 0x3f) shl 8) or (data[cursor + 1].toInt() and 0xff)
                    if (pointer >= data.size) return null
                    if (next < 0) next = cursor + 2
                    cursor = pointer
                    continue
                }
                if ((length and 0xc0) != 0 || length > 63 || cursor + 1 + length > data.size) return null
                val label = data.copyOfRange(cursor + 1, cursor + 1 + length).toString(Charsets.US_ASCII)
                if (label.isBlank() || label.any { it.code !in 33..126 }) return null
                labels += label
                if (labels.sumOf { it.length + 1 } > 254) return null
                cursor += length + 1
            }
            return null
        }

        private fun u16(data: ByteArray, offset: Int): Int =
            ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)

        private fun u32(data: ByteArray, offset: Int): Long =
            ((data[offset].toLong() and 0xff) shl 24) or
                ((data[offset + 1].toLong() and 0xff) shl 16) or
                ((data[offset + 2].toLong() and 0xff) shl 8) or
                (data[offset + 3].toLong() and 0xff)
    }
}
