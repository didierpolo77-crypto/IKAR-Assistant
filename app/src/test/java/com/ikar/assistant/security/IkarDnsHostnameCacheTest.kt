package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class IkarDnsHostnameCacheTest {
    @Test fun parsesIpv4AnswerAndCorrelatesDomainToAddress() {
        IkarDnsHostnameCache.clear()
        IkarDnsHostnameCache.recordDnsResponse(response("example.com", byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34)), 1_000L)
        assertEquals("example.com", IkarDnsHostnameCache.hostForIp("93.184.216.34", 2_000L))
    }

    @Test fun expiresAnswerAtDnsTtl() {
        IkarDnsHostnameCache.clear()
        IkarDnsHostnameCache.recordDnsResponse(response("example.com", byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34), ttl = 1), 1_000L)
        assertNull(IkarDnsHostnameCache.hostForIp("93.184.216.34", 2_001L))
    }

    @Test fun refusesAmbiguousSharedIpRatherThanGuessingDomain() {
        IkarDnsHostnameCache.clear()
        val ip = byteArrayOf(203.toByte(), 0, 113, 8)
        IkarDnsHostnameCache.recordDnsResponse(response("one.example", ip), 1_000L)
        IkarDnsHostnameCache.recordDnsResponse(response("two.example", ip), 1_000L)
        assertNull(IkarDnsHostnameCache.hostForIp("203.0.113.8", 2_000L))
    }

    @Test fun malformedAndQueryOnlyPacketsAreIgnored() {
        assertNull(IkarDnsHostnameCache.DnsResponseParser.parse(byteArrayOf(1, 2, 3)))
        val query = response("example.com", byteArrayOf(1, 2, 3, 4)).copyOf()
        query[2] = 0x01
        query[3] = 0x00
        assertNull(IkarDnsHostnameCache.DnsResponseParser.parse(query))
    }

    private fun response(host: String, ip: ByteArray, ttl: Int = 60): ByteArray {
        val qname = host.split(".").flatMap { label ->
            listOf(label.length.toByte()) + label.toByteArray(Charsets.US_ASCII).toList()
        } + 0.toByte()
        val out = ArrayList<Byte>()
        fun add16(value: Int) { out += (value ushr 8).toByte(); out += value.toByte() }
        fun add32(value: Int) { out += (value ushr 24).toByte(); out += (value ushr 16).toByte(); out += (value ushr 8).toByte(); out += value.toByte() }
        add16(0x1234); add16(0x8180); add16(1); add16(1); add16(0); add16(0)
        out.addAll(qname); add16(1); add16(1)
        out += 0xc0.toByte(); out += 0x0c.toByte()
        add16(1); add16(1); add32(ttl); add16(4)
        out.addAll(ip.toList())
        return out.toByteArray()
    }
}
