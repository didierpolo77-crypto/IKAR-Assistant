package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class WebReputationStoreTest {
    @Test
    fun normalizesPublicDomainNamesToAscii() {
        assertEquals("example.com", WebReputationStore.normalizeDomain(" Example.COM. "))
        assertEquals("xn--bcher-kva.example", WebReputationStore.normalizeDomain("bücher.example"))
    }

    @Test
    fun rejectsUrlsWildcardsAndMalformedHosts() {
        assertNull(WebReputationStore.normalizeDomain("https://example.com/path"))
        assertNull(WebReputationStore.normalizeDomain("*.example.com"))
        assertNull(WebReputationStore.normalizeDomain("bad..example"))
        assertNull(WebReputationStore.normalizeDomain("example.com:443"))
        assertNull(WebReputationStore.normalizeDomain("not a domain"))
    }

    @Test
    fun excludesLocalAndDocumentationDomainsFromThreatFeeds() {
        assertNull(WebReputationStore.normalizeDomain("localhost"))
        assertNull(WebReputationStore.normalizeDomain("printer.local"))
        assertNull(WebReputationStore.normalizeDomain("sample.example"))
        assertNull(WebReputationStore.normalizeDomain("example.invalid"))
        assertNull(WebReputationStore.normalizeDomain("unit.test"))
    }

    @Test
    fun rejectsSingleLabelAndOverlongLabels() {
        assertNull(WebReputationStore.normalizeDomain("intranet"))
        assertNull(WebReputationStore.normalizeDomain("a".repeat(64) + ".com"))
        assertEquals("sub.example.com", WebReputationStore.normalizeDomain("sub.example.com"))
    }
}
