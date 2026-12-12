package com.ikar.assistant.security

/**
 * Static manifest triage. An exported component is a review signal, not proof of
 * compromise: Android components may be intentionally public or protected elsewhere.
 */
object ApkComponentRiskAnalyzer {
    data class Component(
        val name: String,
        val type: String,
        val exported: Boolean,
        val permission: String?
    )

    fun assess(components: List<Component>): List<String> =
        components.asSequence()
            .filter { it.exported && it.permission.isNullOrBlank() }
            .map { "Composant ${it.type} exporté sans permission dédiée : ${it.name}" }
            .distinct()
            .take(100)
            .toList()
}
