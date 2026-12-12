package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RansomwareActivityPolicyTest {
    @Test
    fun firstAuditOnlyCreatesBaseline() {
        val result = RansomwareActivityPolicy.assess(false, 40, 0, 0, 0, emptyList())
        assertFalse(result.alert)
        assertTrue(result.message.startsWith("Référence créée"))
    }

    @Test
    fun highDeletionBurstRaisesAlert() {
        val result = RansomwareActivityPolicy.assess(true, 100, 0, 1, 12, emptyList())
        assertTrue(result.alert)
        assertTrue(result.message.contains("volume inhabituel"))
    }

    @Test
    fun suspiciousExtensionRaisesAlertEvenForOneFile() {
        val result = RansomwareActivityPolicy.assess(true, 100, 1, 0, 0, listOf("photo.locked"))
        assertTrue(result.alert)
        assertTrue(result.message.contains("extension"))
    }

    @Test
    fun moderateActivityRequestsReviewWithoutAlert() {
        val result = RansomwareActivityPolicy.assess(true, 100, 1, 8, 3, emptyList())
        assertFalse(result.alert)
        assertTrue(result.message.contains("sous le seuil"))
    }

    @Test
    fun ordinaryActivityStaysQuiet() {
        val result = RansomwareActivityPolicy.assess(true, 100, 1, 1, 0, emptyList())
        assertFalse(result.alert)
        assertEquals("Aucun changement massif détecté lors de cet audit.", result.message)
    }
}
