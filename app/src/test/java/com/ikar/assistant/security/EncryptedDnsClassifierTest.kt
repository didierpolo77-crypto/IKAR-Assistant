package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class EncryptedDnsClassifierTest {
    @Test fun detectsDnsOverTlsByPortOnlyAsProbable() {
        assertEquals("DoT probable (TCP/853)", EncryptedDnsClassifier.classify(6, 853, null))
        assertEquals("DoQ probable (UDP/853)", EncryptedDnsClassifier.classify(17, 853, null))
    }

    @Test fun identifiesKnownDohEndpointOnlyWhenHostnameIsCorrelated() {
        assertEquals(
            "DoH probable (endpoint connu sur 443)",
            EncryptedDnsClassifier.classify(6, 443, "dns.google")
        )
        assertNull(EncryptedDnsClassifier.classify(6, 443, null))
        assertNull(EncryptedDnsClassifier.classify(6, 443, "www.example.com"))
    }

    @Test fun ignoresUnrelatedPortsAndProtocols() {
        assertNull(EncryptedDnsClassifier.classify(17, 5353, "dns.google"))
        assertNull(EncryptedDnsClassifier.classify(1, 853, null))
    }
    @Test fun marksUnknownHttpsAndQuicDomainsAsUnverifiable() {
        assertEquals(
            "HTTPS/QUIC chiffré : aucun nom de domaine fiable n'est disponible. DoH n'est pas confirmé.",
            EncryptedDnsClassifier.domainVisibility(6, 443, null, null)
        )
        assertEquals(
            "Résolveur DoH probable détecté ; les domaines demandés dans ce canal restent invisibles.",
            EncryptedDnsClassifier.domainVisibility(6, 443, "dns.google", "DoH probable (endpoint connu sur 443)")
        )
    }

    @Test fun neverLabelsOrdinaryHttpsAsConfirmedDoh() {
        assertNull(EncryptedDnsClassifier.classify(6, 443, "www.example.com"))
        assertEquals(
            "HTTPS/QUIC chiffré : aucun nom de domaine fiable n'est disponible. DoH n'est pas confirmé.",
            EncryptedDnsClassifier.domainVisibility(17, 443, null, null)
        )
    }

}

