package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkComponentRiskAnalyzerTest {
    @Test
    fun flagsExportedComponentWithoutPermission() {
        val findings = ApkComponentRiskAnalyzer.assess(
            listOf(
                ApkComponentRiskAnalyzer.Component("com.sample.OpenActivity", "activité", true, null),
                ApkComponentRiskAnalyzer.Component("com.sample.PrivateService", "service", false, null)
            )
        )
        assertEquals(1, findings.size)
        assertTrue(findings.single().contains("OpenActivity"))
    }

    @Test
    fun doesNotFlagProtectedExportedComponent() {
        val findings = ApkComponentRiskAnalyzer.assess(
            listOf(ApkComponentRiskAnalyzer.Component("com.sample.ProtectedReceiver", "récepteur", true, "com.sample.SIGNATURE"))
        )
        assertTrue(findings.isEmpty())
    }
}
