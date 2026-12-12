package com.ikar.assistant.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LocalSocks5RelayTest {
    @Test
    fun requiresMatchingSocks5Credentials() {
        assertEquals(true, LocalSocks5Relay.credentialsMatch("ikar", "secret", "ikar", "secret"))
        assertEquals(false, LocalSocks5Relay.credentialsMatch("ikar", "secret", "other", "secret"))
        assertEquals(false, LocalSocks5Relay.credentialsMatch("ikar", "secret", "ikar", "wrong"))
    }

    @Test
    fun parsesNumericIpv4UdpAssociateFrame() {
        val frame = byteArrayOf(
            0, 0, 0, 1,
            8, 8, 8, 8,
            0x01, 0xbb.toByte(),
            0x42
        )
        val parsed = LocalSocks5Relay.parseUdpFrame(frame, 0, frame.size)
        requireNotNull(parsed)
        assertEquals("8.8.8.8", parsed.first.address.hostAddress)
        assertEquals(443, parsed.first.port)
        assertArrayEquals(byteArrayOf(0x42), parsed.second)
    }

    @Test
    fun rejectsFragmentedUdpFrames() {
        val frame = byteArrayOf(0, 0, 1, 1, 8, 8, 8, 8, 0, 53, 1)
        assertNull(LocalSocks5Relay.parseUdpFrame(frame, 0, frame.size))
    }

    @Test
    fun rejectsDomainNamesToAvoidDnsRecursion() {
        val frame = byteArrayOf(0, 0, 0, 3, 1, 0x61, 0, 53, 1)
        assertNull(LocalSocks5Relay.parseUdpFrame(frame, 0, frame.size))
    }

    @Test
    fun rejectsTruncatedAddressAndPort() {
        val frame = byteArrayOf(0, 0, 0, 1, 8, 8, 8, 8, 0)
        assertNull(LocalSocks5Relay.parseUdpFrame(frame, 0, frame.size))
    }
    @Test
    fun observesDnsTcpMessageAcrossSeveralSegments() {
        val observed = mutableListOf<ByteArray>()
        val observer = DnsTcpResponseObserver { observed += it }
        val dns = ByteArray(12).apply { this[2] = 0x81.toByte(); this[5] = 1 }
        val framed = byteArrayOf(0, dns.size.toByte()) + dns
        observer.accept(framed.copyOfRange(0, 3), 3)
        observer.accept(framed.copyOfRange(3, framed.size), framed.size - 3)
        assertEquals(1, observed.size)
        assertArrayEquals(dns, observed.single())
    }

    @Test
    fun observesMultipleDnsTcpMessagesInOneSegment() {
        val observed = mutableListOf<ByteArray>()
        val observer = DnsTcpResponseObserver { observed += it }
        val dns = ByteArray(12).apply { this[2] = 0x81.toByte(); this[5] = 1 }
        val framed = byteArrayOf(0, 12) + dns + byteArrayOf(0, 12) + dns
        observer.accept(framed, framed.size)
        assertEquals(2, observed.size)
    }

}
