package com.ikar.assistant.security

import android.content.Context
import android.provider.Settings

/** Reads Android's user-selected Private DNS mode; this is configuration metadata, not packet inspection. */
internal object IkarPrivateDnsInspector {
    fun snapshot(context: Context): Map<String, Any> {
        val resolver = context.applicationContext.contentResolver
        val mode = runCatching { Settings.Global.getString(resolver, "private_dns_mode") }.getOrNull()
            ?.lowercase()?.trim().orEmpty().ifBlank { "unknown" }
        val hostname = runCatching { Settings.Global.getString(resolver, "private_dns_specifier") }.getOrNull()
            ?.trim().orEmpty()
        val status = when (mode) {
            "off" -> "DNS privé Android désactivé"
            "opportunistic" -> "DNS privé automatique — DoT selon le réseau"
            "hostname" -> if (hostname.isNotBlank()) "DNS privé strict configuré (DoT)" else "DNS privé strict sans nom de serveur lisible"
            else -> "Mode DNS privé Android non déterminé"
        }
        return mapOf(
            "mode" to mode,
            "hostname" to hostname,
            "enabled" to (mode == "opportunistic" || mode == "hostname"),
            "status" to status,
            "inspection" to "Le réglage Android est détecté ; les requêtes DoT/DoH externes restent chiffrées et ne sont pas déchiffrées par IKAR."
        )
    }
}
