package com.ikar.assistant.security

import java.net.InetAddress
import java.util.Locale

/**
 * Deterministic, side-effect-free policy evaluator.
 *
 * No DNS, disk, socket, or UI work is allowed here: callers publish an immutable
 * rule snapshot and evaluate the original flow metadata on the packet path.
 */
class IkarNetworkPolicyEngine(
    private val defaultAction: Action = Action.ALLOW
) {
    enum class Action { ALLOW, BLOCK, LOG_ONLY }
    enum class Protocol { TCP, UDP, ANY }
    enum class Source { USER, THREAT_INTEL, APP_DEFAULT, GLOBAL }

    data class Flow(
        /** null means Android could not attribute this tuple to an app. */
        val uid: Int?,
        val packageName: String? = null,
        val destinationHost: String? = null,
        /** Numeric IPv4/IPv6 only; never resolve a hostname on the packet path. */
        val destinationIp: String? = null,
        val destinationPort: Int,
        val protocol: Protocol
    )

    data class Rule(
        val id: String,
        val action: Action,
        val source: Source,
        val enabled: Boolean = true,
        val appUid: Int? = null,
        val packageName: String? = null,
        val domain: String? = null,
        val ipOrCidr: String? = null,
        val protocol: Protocol = Protocol.ANY,
        val port: Int? = null,
        /** Higher values win among rules with the same safety/source class. */
        val priority: Int = 0,
        val expiresAtEpochMillis: Long? = null,
        val reason: String = ""
    )

    data class Decision(
        val action: Action,
        val ruleId: String?,
        val source: Source,
        val reason: String
    )

    fun evaluate(
        flow: Flow,
        rules: List<Rule>,
        nowEpochMillis: Long = System.currentTimeMillis(),
        knownThreat: Boolean = false
    ): Decision {
        require(flow.destinationPort in 1..65535) { "Invalid destination port" }

        val active = rules.asSequence()
            .filter { it.enabled }
            .filter { it.expiresAtEpochMillis == null || it.expiresAtEpochMillis > nowEpochMillis }
            .filter { matches(it, flow) }
            .toList()

        // Source precedence is explicit; ordering in the caller's list never changes policy.
        best(active.filter { it.source == Source.USER && it.action == Action.BLOCK })
            ?.let { return it.toDecision() }

        if (knownThreat) {
            return Decision(Action.BLOCK, null, Source.THREAT_INTEL, "Indicateur de menace confirmé")
        }

        best(active.filter { it.source == Source.THREAT_INTEL && it.action == Action.BLOCK })
            ?.let { return it.toDecision() }

        // LOG_ONLY is an explicit user policy: keep the flow open but retain a distinct audit event.
        best(active.filter { it.source == Source.USER && it.action == Action.LOG_ONLY })
            ?.let { return it.toDecision() }

        // A user allow can override ordinary app/global defaults, never a confirmed threat.
        best(active.filter { it.source == Source.USER && it.action == Action.ALLOW })
            ?.let { return it.toDecision() }

        best(active.filter { it.source == Source.APP_DEFAULT })
            ?.let { return it.toDecision() }

        best(active.filter { it.source == Source.GLOBAL })
            ?.let { return it.toDecision() }

        return Decision(defaultAction, null, Source.GLOBAL, "Règle générale par défaut")
    }

    private fun best(candidates: List<Rule>): Rule? = candidates
        .sortedWith(
            compareByDescending<Rule> { it.priority }
                .thenByDescending { it.specificity() }
                .thenBy { it.id }
        )
        .firstOrNull()

    private fun Rule.specificity(): Int =
        (if (appUid != null) 4 else 0) +
            (if (packageName != null) 4 else 0) +
            (if (domain != null) 2 else 0) +
            (if (ipOrCidr != null) 2 else 0) +
            (if (protocol != Protocol.ANY) 1 else 0) +
            (if (port != null) 1 else 0)

    private fun Rule.toDecision() =
        Decision(action, id, source, reason.ifBlank { "Règle $id" })

    private fun matches(rule: Rule, flow: Flow): Boolean {
        // Per-app rules must never match an unknown owner UID, even if a stale
        // package string was accidentally attached to the flow.
        if ((rule.appUid != null || rule.packageName != null) && flow.uid == null) return false
        if (rule.appUid != null && rule.appUid != flow.uid) return false
        if (rule.packageName != null &&
            !rule.packageName.equals(flow.packageName, ignoreCase = true)
        ) return false
        if (rule.protocol != Protocol.ANY && rule.protocol != flow.protocol) return false
        if (rule.port != null && rule.port != flow.destinationPort) return false
        if (rule.domain != null && !domainMatches(flow.destinationHost, rule.domain)) return false
        if (rule.ipOrCidr != null && !ipMatches(flow.destinationIp, rule.ipOrCidr)) return false
        return true
    }

    private fun domainMatches(rawHost: String?, rawRule: String): Boolean {
        val host = normalizeDomain(rawHost) ?: return false
        val rule = normalizeDomain(rawRule) ?: return false
        return host == rule || host.endsWith(".$rule")
    }

    private fun normalizeDomain(value: String?): String? {
        val host = value?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT) ?: return null
        if (host.isBlank() || host.length > 253 || host.contains('/') || host.contains(':')) return null
        return runCatching {
            val ascii = java.net.IDN.toASCII(host, java.net.IDN.USE_STD3_ASCII_RULES)
            if (ascii.split('.').any { it.isBlank() || it.length > 63 }) null else ascii
        }.getOrNull()
    }

    private fun ipMatches(rawIp: String?, rawNetwork: String): Boolean {
        val ip = parseNumericIp(rawIp) ?: return false
        val parts = rawNetwork.split('/', limit = 2)
        val network = parseNumericIp(parts[0]) ?: return false
        if (ip.size != network.size) return false
        val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return false else network.size * 8
        if (prefix !in 0..(network.size * 8)) return false
        val wholeBytes = prefix / 8
        val remainingBits = prefix % 8
        for (i in 0 until wholeBytes) if (ip[i] != network[i]) return false
        if (remainingBits > 0) {
            val mask = (0xff shl (8 - remainingBits)) and 0xff
            if ((ip[wholeBytes].toInt() and mask) != (network[wholeBytes].toInt() and mask)) return false
        }
        return true
    }

    /**
     * Parse literals only. InetAddress.getByName() may perform DNS for a bare
     * hostname, so IPv4 is parsed manually and IPv6 must contain a colon first.
     */
    private fun parseNumericIp(value: String?): ByteArray? {
        val raw = value?.trim() ?: return null
        if (raw.isBlank()) return null
        if (!raw.contains(':')) {
            val octets = raw.split('.')
            if (octets.size != 4) return null
            val values = octets.map { part ->
                if (part.isEmpty() || part.length > 3 || part.any { !it.isDigit() }) return null
                part.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
            }
            return ByteArray(4) { values[it].toByte() }
        }
        if (raw.any { !(it.isDigit() || it in ":abcdefABCDEF") }) return null
        return runCatching {
            InetAddress.getByName(raw).takeIf { it.address.size == 16 }?.address
        }.getOrNull()
    }
}
