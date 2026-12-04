package com.ikar.assistant.security

import java.net.InetAddress
import java.util.Locale

/**
 * Deterministic, side-effect-free policy evaluator.
 *
 * This class does not open sockets, resolve DNS, access disk, or display UI.
 * Callers publish an immutable rule snapshot and evaluate each flow against it.
 */
class IkarNetworkPolicyEngine(
    private val defaultAction: Action = Action.ALLOW
) {
    enum class Action { ALLOW, BLOCK, LOG_ONLY }
    enum class Protocol { TCP, UDP, ANY }
    enum class Source { USER, THREAT_INTEL, APP_DEFAULT, GLOBAL }

    data class Flow(
        val uid: Int?,
        val packageName: String? = null,
        val destinationHost: String? = null,
        /** Numeric IPv4/IPv6 address only. Hostnames must never be resolved here. */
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

        // Explicit user blocks and confirmed threat blocks have highest priority.
        val hardBlock = active.firstOrNull {
            it.action == Action.BLOCK && it.source == Source.USER
        }
        if (hardBlock != null) return hardBlock.toDecision()

        if (knownThreat) {
            return Decision(Action.BLOCK, null, Source.THREAT_INTEL, "Indicateur de menace confirmé")
        }

        val threatBlock = active.firstOrNull {
            it.action == Action.BLOCK && it.source == Source.THREAT_INTEL
        }
        if (threatBlock != null) return threatBlock.toDecision()

        // A user allow can override ordinary app/global defaults, not a confirmed threat.
        val userAllow = active.firstOrNull {
            it.action == Action.ALLOW && it.source == Source.USER
        }
        if (userAllow != null) return userAllow.toDecision()

        val appRule = active.firstOrNull { it.source == Source.APP_DEFAULT }
        if (appRule != null) return appRule.toDecision()

        val globalRule = active.firstOrNull { it.source == Source.GLOBAL }
        if (globalRule != null) return globalRule.toDecision()

        return Decision(defaultAction, null, Source.GLOBAL, "Règle générale par défaut")
    }

    private fun Rule.toDecision() = Decision(action, id, source, reason.ifBlank { "Règle $id" })

    private fun matches(rule: Rule, flow: Flow): Boolean {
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

    private fun parseNumericIp(value: String?): ByteArray? {
        val raw = value?.trim() ?: return null
        if (raw.isBlank() || raw.any { !(it.isDigit() || it in ".:abcdefABCDEF") }) return null
        return runCatching {
            val address = InetAddress.getByName(raw)
            // getByName must not be allowed to resolve hostnames.
            if (address.hostAddress == null) null else address.address
        }.getOrNull()
    }
}
