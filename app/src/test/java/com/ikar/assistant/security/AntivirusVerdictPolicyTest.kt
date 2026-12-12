package com.ikar.assistant.security

import org.junit.Assert.assertEquals
import org.junit.Test

class AntivirusVerdictPolicyTest {
    @Test
    fun exactHashMatchTakesPrecedenceOverOtherSignals() {
        assertEquals(
            "Malware identifié par empreinte SHA-256 — confirmation exacte",
            AntivirusVerdictPolicy.evaluate(
                malformed = false,
                exactHashMatch = true,
                yaraMatchCount = 1,
                urlhausMatch = true,
                otherIndicators = true,
                officialYaraAvailable = true
            )
        )
    }

    @Test
    fun malformedApkIsNotReportedAsMalwareOrClean() {
        assertEquals(
            "Fichier invalide ou non vérifiable",
            AntivirusVerdictPolicy.evaluate(
                malformed = true,
                exactHashMatch = false,
                yaraMatchCount = 0,
                urlhausMatch = false,
                otherIndicators = false,
                officialYaraAvailable = true
            )
        )
    }

    @Test
    fun yaraMatchRequiresReviewInsteadOfAutomaticQuarantine() {
        assertEquals(
            "Règle YARA locale déclenchée — vérification recommandée",
            AntivirusVerdictPolicy.evaluate(
                malformed = false,
                exactHashMatch = false,
                yaraMatchCount = 1,
                urlhausMatch = false,
                otherIndicators = false,
                officialYaraAvailable = true
            )
        )
    }

    @Test
    fun missingNativeYaraProducesPartialCoverageVerdict() {
        val verdict = AntivirusVerdictPolicy.evaluate(
            malformed = false,
            exactHashMatch = false,
            yaraMatchCount = 0,
            urlhausMatch = false,
            otherIndicators = false,
            officialYaraAvailable = false
        )
        assertEquals(true, verdict.startsWith("Analyse partielle"))
    }

    @Test
    fun noMatchesWithNativeYaraDoesNotClaimAbsoluteSafety() {
        val verdict = AntivirusVerdictPolicy.evaluate(
            malformed = false,
            exactHashMatch = false,
            yaraMatchCount = 0,
            urlhausMatch = false,
            otherIndicators = false,
            officialYaraAvailable = true
        )
        assertEquals(true, verdict.contains("ne garantit pas l'absence de malware"))
    }
}
