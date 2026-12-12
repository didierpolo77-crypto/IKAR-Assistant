package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Test

class AntivirusAlertPolicyTest {
    @Test
    fun exactMalwareBazaarHashIsCritical() {
        val summary = summary(detections = listOf("Correspondance exacte MalwareBazaar — famille test"))
        assertEquals(AntivirusAlertSeverity.CRITICAL, AntivirusAlertPolicy.classify(summary).single().severity)
    }

    @Test
    fun yaraAndUrlhausIndicatorsAreHigh() {
        val summary = summary(detections = listOf(
            "Règle(s) YARA déclenchée(s) : test",
            "SHA-256 présent dans les indicateurs URLhaus"
        ))
        assertEquals(
            listOf(AntivirusAlertSeverity.HIGH, AntivirusAlertSeverity.HIGH),
            AntivirusAlertPolicy.classify(summary).map { it.severity }
        )
    }

    @Test
    fun heuristicAndIncompleteScansUseModerateAndInfo() {
        val summary = summary(
            detections = listOf("Analyse des accès Android : permission inhabituelle"),
            unscanned = listOf("APK inaccessible"),
            partial = listOf("libyara indisponible")
        )
        assertEquals(
            listOf(AntivirusAlertSeverity.MODERATE, AntivirusAlertSeverity.INFO, AntivirusAlertSeverity.INFO),
            AntivirusAlertPolicy.classify(summary).map { it.severity }
        )
    }

    private fun summary(
        detections: List<String> = emptyList(),
        unscanned: List<String> = emptyList(),
        partial: List<String> = emptyList()
    ) = InstalledAppScanSummary(1, 1, detections, unscanned, partial, 0)
}
