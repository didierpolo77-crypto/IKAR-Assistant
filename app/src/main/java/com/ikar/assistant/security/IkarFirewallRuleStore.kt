package com.ikar.assistant.security

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Small durable rule snapshot store. Packet callbacks only consume an already
 * loaded immutable list; SharedPreferences/JSON work happens on control paths.
 */
object IkarFirewallRuleStore {
    private const val PREFS = "ikar_firewall_rules"
    private const val KEY_RULES = "rules"

    @Synchronized
    fun load(context: Context): List<IkarNetworkPolicyEngine.Rule> {
        val raw = context.applicationContext
            .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_RULES, "[]") ?: "[]"
        return runCatching {
            val array = JSONArray(raw)
            buildList {
                for (index in 0 until array.length()) {
                    val item = array.optJSONObject(index) ?: continue
                    val action = enumValue<IkarNetworkPolicyEngine.Action>(item, "action") ?: continue
                    val source = enumValue<IkarNetworkPolicyEngine.Source>(item, "source") ?: continue
                    val protocol = enumValue<IkarNetworkPolicyEngine.Protocol>(item, "protocol")
                        ?: IkarNetworkPolicyEngine.Protocol.ANY
                    val id = item.optString("id").takeIf { it.isNotBlank() } ?: continue
                    add(
                        IkarNetworkPolicyEngine.Rule(
                            id = id,
                            action = action,
                            source = source,
                            enabled = item.optBoolean("enabled", true),
                            appUid = item.nullableInt("appUid"),
                            packageName = item.nullableString("packageName"),
                            domain = item.nullableString("domain"),
                            ipOrCidr = item.nullableString("ipOrCidr"),
                            protocol = protocol,
                            port = item.nullableInt("port"),
                            priority = item.optInt("priority", 0),
                            expiresAtEpochMillis = item.nullableLong("expiresAtEpochMillis"),
                            reason = item.optString("reason", "")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun replace(context: Context, rules: List<IkarNetworkPolicyEngine.Rule>) {
        val payload = JSONArray().apply {
            rules.forEach { rule ->
                put(
                    JSONObject()
                        .put("id", rule.id)
                        .put("action", rule.action.name)
                        .put("source", rule.source.name)
                        .put("enabled", rule.enabled)
                        .putNullable("appUid", rule.appUid)
                        .putNullable("packageName", rule.packageName)
                        .putNullable("domain", rule.domain)
                        .putNullable("ipOrCidr", rule.ipOrCidr)
                        .put("protocol", rule.protocol.name)
                        .putNullable("port", rule.port)
                        .put("priority", rule.priority)
                        .putNullable("expiresAtEpochMillis", rule.expiresAtEpochMillis)
                        .put("reason", rule.reason)
                )
            }
        }
        check(
            context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString(KEY_RULES, payload.toString()).commit()
        ) { "Impossible d'enregistrer les règles du pare-feu." }

        // Publish the committed snapshot immediately. The native packet hook
        // reads this AtomicReference, so app/domain toggles take effect without
        // stopping and restarting the VPN tunnel.
        HevNativeFlowCallback.updateRules(rules)
    }

    @Synchronized
    fun upsert(context: Context, rule: IkarNetworkPolicyEngine.Rule) {
        val updated = load(context).filterNot { it.id == rule.id } + rule
        replace(context, updated)
    }

    @Synchronized
    fun remove(context: Context, ruleId: String) {
        replace(context, load(context).filterNot { it.id == ruleId })
    }

    private inline fun <reified T : Enum<T>> enumValue(json: JSONObject, key: String): T? =
        runCatching { enumValueOf<T>(json.optString(key)) }.getOrNull()

    private fun JSONObject.nullableString(key: String): String? =
        if (isNull(key)) null else optString(key).takeIf { it.isNotBlank() }

    private fun JSONObject.nullableInt(key: String): Int? =
        if (isNull(key) || !has(key)) null else optInt(key)

    private fun JSONObject.nullableLong(key: String): Long? =
        if (isNull(key) || !has(key)) null else optLong(key)

    private fun JSONObject.putNullable(key: String, value: Any?): JSONObject =
        put(key, value ?: JSONObject.NULL)
}
