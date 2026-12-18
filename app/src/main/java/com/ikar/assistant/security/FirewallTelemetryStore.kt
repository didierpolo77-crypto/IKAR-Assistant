package com.ikar.assistant.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.ArrayDeque
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Bounded local history of original flows seen by the native Hev policy hook. */
object FirewallTelemetryStore {
    private const val PREFS = "ikar_firewall_flow_history"
    private const val KEY_EVENTS = "events"
    private const val KEY_DNS_EVENTS = "dns_events"
    private const val MAX_EVENTS = 300
    private const val MAX_DNS_EVENTS = 300
    private const val RECENT_WINDOW_MS = 5 * 60 * 1000L
    private val lock = Any()
    private val events = ArrayDeque<JSONObject>()
    private val dnsEvents = ArrayDeque<JSONObject>()
    @Volatile private var initialized = false
    private var preferences: android.content.SharedPreferences? = null
    private val writer = ThreadPoolExecutor(
        1, 1, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(64),
        { runnable -> Thread(runnable, "ikar-firewall-history").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardOldestPolicy()
    )

    fun initialize(context: Context) {
        if (initialized) return
        synchronized(lock) {
            if (initialized) return
            val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            preferences = prefs
            runCatching {
                val stored = JSONArray(prefs.getString(KEY_EVENTS, "[]") ?: "[]")
                for (index in stored.length() - 1 downTo 0) {
                    val item = stored.optJSONObject(index) ?: continue
                    events.addLast(JSONObject(item.toString()))
                    if (events.size >= MAX_EVENTS) break
                }
            }
            runCatching {
                val storedDns = JSONArray(prefs.getString(KEY_DNS_EVENTS, "[]") ?: "[]")
                for (index in storedDns.length() - 1 downTo 0) {
                    val item = storedDns.optJSONObject(index) ?: continue
                    dnsEvents.addLast(JSONObject(item.toString()))
                    if (dnsEvents.size >= MAX_DNS_EVENTS) break
                }
            }
            initialized = true
        }
    }

    fun record(
        protocol: Int, sourceAddress: String, sourcePort: Int,
        destinationAddress: String, destinationPort: Int, uid: Int?,
        appNames: List<String>, packageNames: List<String>,
        allowed: Boolean, reason: String,
        destinationHost: String? = null,
        policyAction: String? = null,
        encryptedDns: String? = null,
        domainVisibility: String? = null,
        timestamp: Long = System.currentTimeMillis()
    ) {
        if (!initialized) return
        val event = JSONObject()
            .put("timestamp", timestamp)
            .put("protocol", if (protocol == 6) "TCP" else if (protocol == 17) "UDP" else protocol.toString())
            .put("sourceAddress", sourceAddress).put("sourcePort", sourcePort)
            .put("destinationAddress", destinationAddress).put("destinationPort", destinationPort)
            .put("destinationHost", destinationHost ?: JSONObject.NULL)
            .put("encryptedDns", encryptedDns ?: JSONObject.NULL)
            .put("domainVisibility", domainVisibility ?: JSONObject.NULL)
            .put("uid", uid ?: JSONObject.NULL)
            .put("appNames", JSONArray(appNames)).put("packageNames", JSONArray(packageNames))
            .put("allowed", allowed)
            .put("policyAction", policyAction ?: if (allowed) "ALLOW" else "BLOCK")
            .put("decision", when (policyAction) {
                "LOG_ONLY" -> "AUTORISÉ — JOURNALISÉ"
                "BLOCK" -> "BLOQUÉ"
                else -> if (allowed) "AUTORISÉ" else "BLOQUÉ"
            })
            .put("reason", reason.ifBlank { if (allowed) "Autorisé par la politique active" else "Bloqué par la politique active" })
        synchronized(lock) {
            events.addFirst(event)
            while (events.size > MAX_EVENTS) events.removeLast()
        }
        writer.execute { persistSnapshot() }
    }

    /**
     * DNS verdict history is separate from UID flow history because the DNS proxy
     * callback supplies the domain and verdict but no originating Android UID.
     */
    fun recordDnsEvent(
        domain: String, queryType: String, status: String, blocked: Boolean,
        reason: String, rules: List<String>, cacheHit: Boolean, dnssec: Boolean,
        elapsedMillis: Int, upstreamId: Int?, timestamp: Long
    ) {
        if (!initialized) return
        val event = JSONObject()
            .put("timestamp", timestamp.takeIf { it > 0L } ?: System.currentTimeMillis())
            .put("domain", domain)
            .put("queryType", queryType)
            .put("status", status)
            .put("blocked", blocked)
            .put("decision", if (blocked) "BLOQUÉ" else "RÉSOLU / AUTORISÉ")
            .put("reason", reason.ifBlank { if (blocked) "Bloqué par le filtre DNS" else "Résolution DNS effectuée" })
            .put("rules", JSONArray(rules))
            .put("cacheHit", cacheHit)
            .put("dnssec", dnssec)
            .put("elapsedMillis", elapsedMillis)
            .put("upstreamId", upstreamId ?: JSONObject.NULL)
            .put("app", "Application non exposée par le rappel DNS")
            .put("attributionNote", "Le rappel DNS ne fournit pas l'UID Android. Voir l'historique des flux Hev pour l'attribution par application.")
        synchronized(lock) {
            dnsEvents.addFirst(event)
            while (dnsEvents.size > MAX_DNS_EVENTS) dnsEvents.removeLast()
        }
        writer.execute { persistSnapshot() }
    }
    fun snapshot(): Map<String, Any> {
        val copy = synchronized(lock) { events.map { JSONObject(it.toString()) } }
        val copyDns = synchronized(lock) { dnsEvents.map { JSONObject(it.toString()) } }
        val now = System.currentTimeMillis()
        val recent = copy.filter { now - it.optLong("timestamp") <= RECENT_WINDOW_MS }
        val apps = linkedMapOf<String, Map<String, Any>>()
        recent.forEach { event ->
            val uid = if (event.isNull("uid")) -1 else event.optInt("uid", -1)
            val key = uid.toString()
            if (!apps.containsKey(key)) {
                val names = event.optJSONArray("appNames").toStringList()
                val packages = event.optJSONArray("packageNames").toStringList()
                apps[key] = mapOf(
                    "uid" to uid,
                    "name" to names.ifEmpty { listOf(if (uid >= 0) "Application UID $uid" else "Application non identifiée") }.joinToString(" / "),
                    "packages" to packages
                )
            }
        }
        val blocked = copy.filterNot { it.optBoolean("allowed") }
        val unknownOwnerFlows = copy.count { it.isNull("uid") }
        val attributionPercent = if (copy.isEmpty()) 0 else
            ((copy.size - unknownOwnerFlows) * 100) / copy.size
        return mapOf(
            "observedApplications" to apps.values.toList(),
            "evaluatedFlowCount" to copy.size,
            "unknownOwnerFlowCount" to unknownOwnerFlows,
            "uidAttributionCoveragePercent" to attributionPercent,
            "destinationIps" to copy.map { it.optString("destinationAddress") }.filter { it.isNotBlank() }.distinct().take(30),
            "destinationPorts" to copy.map { it.optInt("destinationPort") }.distinct().sorted(),
            "knownDomains" to copy.map { it.optString("destinationHost") }.filter { it.isNotBlank() }.distinct().take(50),
            "encryptedDnsFlows" to copy.filter { !it.isNull("encryptedDns") }.map { event ->
                mapOf(
                    "app" to event.optJSONArray("appNames").toStringList().joinToString(" / ").ifBlank { "Application non identifiée" },
                    "destination" to event.optString("destinationAddress"),
                    "port" to event.optInt("destinationPort"),
                    "classification" to event.optString("encryptedDns"),
                    "timestamp" to event.optLong("timestamp")
                )
            }.distinctBy { "${it["destination"]}:${it["port"]}:${it["classification"]}" }.take(20),
            "allowedFlowCount" to copy.count { it.optBoolean("allowed") && it.optString("policyAction", "ALLOW") != "LOG_ONLY" },
            "loggedOnlyFlowCount" to copy.count { it.optString("policyAction") == "LOG_ONLY" },
            "blockedFlowCount" to blocked.size,
            "blockedReasons" to blocked.map { it.optString("reason") }.filter { it.isNotBlank() }.distinct().take(10),
            "dnsHistory" to copyDns.map { event ->
                mapOf(
                    "timestamp" to event.optLong("timestamp"),
                    "domain" to event.optString("domain"),
                    "queryType" to event.optString("queryType"),
                    "status" to event.optString("status"),
                    "blocked" to event.optBoolean("blocked"),
                    "decision" to event.optString("decision"),
                    "reason" to event.optString("reason"),
                    "rules" to event.optJSONArray("rules").toStringList(),
                    "cacheHit" to event.optBoolean("cacheHit"),
                    "dnssec" to event.optBoolean("dnssec"),
                    "elapsedMillis" to event.optInt("elapsedMillis"),
                    "upstreamId" to if (event.isNull("upstreamId")) -1 else event.optInt("upstreamId"),
                    "app" to event.optString("app"),
                    "attributionNote" to event.optString("attributionNote")
                )
            },
            "dnsEvaluatedQueryCount" to copyDns.size,
            "dnsBlockedQueryCount" to copyDns.count { it.optBoolean("blocked") },
            "dnsAllowedQueryCount" to copyDns.count { !it.optBoolean("blocked") },
            "history" to copy.map { event ->
                mapOf(
                    "timestamp" to event.optLong("timestamp"), "protocol" to event.optString("protocol"),
                    "app" to event.optJSONArray("appNames").toStringList().joinToString(" / ").ifBlank { "Application non identifiée" },
                    "uid" to if (event.isNull("uid")) -1 else event.optInt("uid", -1),
                    "sourceAddress" to event.optString("sourceAddress"), "sourcePort" to event.optInt("sourcePort"),
                    "destinationAddress" to event.optString("destinationAddress"), "destinationPort" to event.optInt("destinationPort"),
                    "destinationHost" to if (event.isNull("destinationHost")) "" else event.optString("destinationHost"),
                    "encryptedDns" to if (event.isNull("encryptedDns")) "" else event.optString("encryptedDns"),
                    "domainVisibility" to if (event.isNull("domainVisibility")) "" else event.optString("domainVisibility"),
                    "allowed" to event.optBoolean("allowed"),
                    "policyAction" to event.optString("policyAction", if (event.optBoolean("allowed")) "ALLOW" else "BLOCK"),
                    "decision" to event.optString("decision"),
                    "reason" to event.optString("reason")
                )
            }
        )
    }

    private fun persistSnapshot() {
        val payloads = synchronized(lock) {
            val flowPayload = JSONArray().apply { events.forEach { put(JSONObject(it.toString())) } }.toString()
            val dnsPayload = JSONArray().apply { dnsEvents.forEach { put(JSONObject(it.toString())) } }.toString()
            flowPayload to dnsPayload
        }
        preferences?.edit()
            ?.putString(KEY_EVENTS, payloads.first)
            ?.putString(KEY_DNS_EVENTS, payloads.second)
            ?.apply()
    }

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return (0 until length()).mapNotNull { index -> optString(index).takeIf { it.isNotBlank() } }
    }
}