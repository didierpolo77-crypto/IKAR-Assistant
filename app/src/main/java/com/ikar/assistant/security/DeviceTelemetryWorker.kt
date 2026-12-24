package com.ikar.assistant.security

import android.content.Context
import android.os.Build
import android.util.Base64
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.ikar.assistant.BuildConfig
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties

object DeviceTelemetryScheduler {
    private const val PERIODIC_WORK = "ikar_base44_device_telemetry"
    private const val IMMEDIATE_WORK = "ikar_base44_device_telemetry_now"

    fun enable(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = PeriodicWorkRequestBuilder<DeviceTelemetryWorker>(15, TimeUnit.MINUTES)
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            PERIODIC_WORK, ExistingPeriodicWorkPolicy.UPDATE, request
        )
    }

    fun syncNow(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = OneTimeWorkRequestBuilder<DeviceTelemetryWorker>()
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            IMMEDIATE_WORK, ExistingWorkPolicy.KEEP, request
        )
    }
}

object IkarBase44DeviceSession {
    private const val PREFS = "ikar_base44_telemetry"
    private const val TOKEN_KEY = "encrypted_device_token"
    private const val DEVICE_ID_KEY = "device_id"
    private const val KEY_ALIAS = "ikar_base44_device_token_v1"

    fun deviceId(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.getString(DEVICE_ID_KEY, null)?.takeIf { it.matches(Regex("^[a-f0-9]{32}$")) }?.let { return it }
        val generated = java.util.UUID.randomUUID().toString().replace("-", "")
        prefs.edit().putString(DEVICE_ID_KEY, generated).apply()
        return generated
    }

    fun readToken(context: Context): String? {
        val encoded = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(TOKEN_KEY, null) ?: return null
        return runCatching {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            require(payload.size > 12)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, payload.copyOfRange(0, 12)))
            String(cipher.doFinal(payload.copyOfRange(12, payload.size)), Charsets.UTF_8)
        }.getOrNull()
    }

    fun pair(context: Context, rawCode: String): Map<String, Any> {
        val code = rawCode.filter { it.isDigit() }
        require(code.length == 10) { "Le code d’appairage doit contenir 10 chiffres." }
        val deviceId = deviceId(context)
        val tokenBytes = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val token = Base64.encodeToString(
            tokenBytes,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )
        val device = JSONObject()
            .put("device_name", Build.DEVICE.ifBlank { Build.MODEL })
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("android_version", Build.VERSION.RELEASE.orEmpty())
            .put("android_sdk", Build.VERSION.SDK_INT)
            .put("app_version", runCatching {
                context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
            }.getOrDefault(""))
            .put("abi", Build.SUPPORTED_ABIS.firstOrNull().orEmpty())
        val body = JSONObject()
            .put("code", code)
            .put("device_id", deviceId)
            .put("device_token", token)
            .put("device", device)
        val endpoint = BuildConfig.BASE44_API_BASE_URL.trimEnd('/') + "/api/device-pairing"
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setRequestProperty("Accept", "application/json")
        }
        try {
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = runCatching { JSONObject(responseText) }.getOrElse { JSONObject() }
            if (status !in 200..299 || !response.optBoolean("ok", false)) {
                val reason = response.optString("error").ifBlank { "HTTP $status" }
                throw IllegalStateException("Appairage Base44 refusé : $reason")
            }
            saveToken(context, token)
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("last_device_id", deviceId)
                .putString("last_status", "Appareil appairé à Base44. Synchronisation programmée.")
                .apply()
            return mapOf("paired" to true, "deviceId" to deviceId, "message" to "Appareil appairé à Base44.")
        } finally {
            connection.disconnect()
        }
    }

    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private fun saveToken(context: Context, token: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val encrypted = cipher.iv + cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(TOKEN_KEY, Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .apply()
    }
}

private object DeviceTelemetryCollector {
    private fun isoTime(epochMillis: Long): String? =
        if (epochMillis > 0L) runCatching { Instant.ofEpochMilli(epochMillis).toString() }.getOrNull() else null

    private fun eventId(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    fun payload(context: Context): JSONObject {
        val yara = runCatching { YaraForgeRulesStatus.diagnostic(context) }.getOrDefault(emptyMap())
        val securityPrefs = context.getSharedPreferences("ikar_security_center", Context.MODE_PRIVATE)
        val notificationPrefs = context.getSharedPreferences("ikar_notification_privacy", Context.MODE_PRIVATE)
        val startupPrefs = context.getSharedPreferences("ikar_startup_diagnostics", Context.MODE_PRIVATE)
        val scanFrequency = context.getSharedPreferences("ikar_protection_settings", Context.MODE_PRIVATE)
            .getString("scanFrequency", "daily") ?: "daily"
        val firewallRunning = runCatching { HevSocks5TunnelBridge.isRunning() }.getOrDefault(false)
        val yaraEngineAvailable = runCatching { NativeYaraEngine.isAvailable() }.getOrDefault(false)
        val yaraInstalled = yara["installed"] == true
        val versionName = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
        }.getOrDefault("")

        val device = JSONObject()
            .put("device_name", Build.DEVICE.ifBlank { Build.MODEL })
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("android_version", Build.VERSION.RELEASE.orEmpty())
            .put("android_sdk", Build.VERSION.SDK_INT)
            .put("app_version", versionName)
            .put("abi", Build.SUPPORTED_ABIS.firstOrNull().orEmpty())
            .put("protection_states", JSONObject()
                .put("antivirus", yaraEngineAvailable)
                .put("yara", yaraInstalled)
                .put("firewall", firewallRunning)
                // Web Shield link checking is independent of the optional VPN firewall.
                // It covers IKAR's browser and links explicitly shared/opened with IKAR;
                // it does not claim transparent inspection inside every third-party browser.
                .put("web_shield", runCatching {
                    context.packageManager.getActivityInfo(
                        android.content.ComponentName(context, IkarSafeBrowserActivity::class.java), 0
                    ).enabled
                }.getOrDefault(false))
                .put("web_shield_mode", "ikar_browser_and_shared_links_no_vpn")
                .put("web_shield_coverage", "in_app_and_explicitly_shared_links_only")
                .put("download_monitoring", securityPrefs.getBoolean("folder_monitoring_enabled", false))
                .put("notification_monitoring", notificationPrefs.getBoolean("listener_connected", false))
                .put("background_monitoring", scanFrequency != "onDemand"))
            .put("yara_database_version", YaraForgeRulesStatus.version(context))
            .put("yara_signature_count", (yara["signatureCount"] as? Number)?.toLong() ?: 0L)
            .put("public_intel_hash_count", runCatching { PublicIntelStore.hashCount(context) }.getOrDefault(0))
            .put("cisa_kev_count", runCatching { PublicIntelStore.cveCount(context) }.getOrDefault(0))
            .put("reported_at", Instant.now().toString())

        isoTime((yara["updatedAt"] as? Number)?.toLong() ?: 0L)?.let { device.put("yara_last_sync_at", it) }
        val publicIntelGeneratedAt = PublicIntelStore.generatedAt(context)
        if (publicIntelGeneratedAt.isNotBlank()) device.put("public_intel_last_sync_at", publicIntelGeneratedAt)
        val failureAt = startupPrefs.getLong("last_failure_at", 0L)
        if (failureAt > System.currentTimeMillis() - TimeUnit.DAYS.toMillis(1)) {
            startupPrefs.getString("last_failure_message", null)?.takeIf { it.isNotBlank() }
                ?.let { device.put("last_error", it.take(500)) }
        }

        val events = JSONArray()
        val firewallHistory = runCatching {
            FirewallTelemetryStore.snapshot()["history"] as? List<*>
        }.getOrNull().orEmpty()
        firewallHistory.take(40).forEach { raw ->
            val item = raw as? Map<*, *> ?: return@forEach
            val timestamp = (item["timestamp"] as? Number)?.toLong() ?: return@forEach
            val allowed = item["allowed"] as? Boolean ?: true
            val policyAction = item["policyAction"]?.toString().orEmpty()
                .ifBlank { if (allowed) "ALLOW" else "BLOCK" }
            val loggedOnly = policyAction == "LOG_ONLY"
            val app = item["app"]?.toString().orEmpty().ifBlank { "Application non identifiée" }
            val protocol = item["protocol"]?.toString().orEmpty()
            val destination = item["destinationAddress"]?.toString().orEmpty()
            val port = item["destinationPort"]?.toString().orEmpty()
            val domain = item["destinationHost"]?.toString().orEmpty()
            val reason = item["reason"]?.toString().orEmpty()
            val key = "firewall|$timestamp|$protocol|$destination|$port|$allowed|$reason"
            events.put(JSONObject()
                .put("event_id", eventId(key))
                .put("module", "firewall")
                .put("event_type", when {
                    loggedOnly -> "network_logged_only"
                    allowed -> "network_allowed"
                    else -> "network_blocked"
                })
                .put("severity", if (allowed) "info" else "medium")
                .put("title", "$app · ${when {
                    loggedOnly -> "Connexion autorisée et journalisée"
                    allowed -> "Connexion autorisée"
                    else -> "Connexion bloquée"
                }}")
                .put("details", listOf("$protocol $destination:$port", domain, reason).filter { it.isNotBlank() }.joinToString(" · "))
                .put("occurred_at", isoTime(timestamp) ?: Instant.now().toString())
                .put("fingerprint", eventId(key)))
        }

        runCatching {
            val recent = JSONArray(startupPrefs.getString("recent_events", "[]") ?: "[]")
            for (index in 0 until recent.length()) {
                val item = recent.optJSONObject(index) ?: continue
                if (item.optBoolean("success", true)) continue
                val timestamp = item.optLong("at", 0L)
                if (timestamp <= 0L || timestamp < System.currentTimeMillis() - TimeUnit.DAYS.toMillis(7)) continue
                val step = item.optString("step").ifBlank { "module inconnu" }
                val detail = listOf(item.optString("errorType"), item.optString("message"))
                    .filter { it.isNotBlank() }.joinToString(" · ")
                val key = "startup|$step|$timestamp|$detail"
                events.put(JSONObject()
                    .put("event_id", eventId(key))
                    .put("module", "startup")
                    .put("event_type", "startup_failure")
                    .put("severity", "high")
                    .put("title", "Échec au démarrage · $step")
                    .put("details", detail.take(2000))
                    .put("occurred_at", isoTime(timestamp) ?: Instant.now().toString())
                    .put("fingerprint", eventId(key)))
            }
        }
        return JSONObject().put("device", device).put("events", events)
    }
}

private object DeviceTelemetryQueue {
    private const val PREFS = "ikar_base44_telemetry"
    private const val KEY = "pending_event_queue"
    private const val MAX_PENDING = 1000
    private const val BATCH_SIZE = 50

    @Synchronized
    fun mergeAndGetBatch(context: Context, fresh: JSONArray): JSONArray {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stored = runCatching { JSONArray(prefs.getString(KEY, "[]") ?: "[]") }.getOrDefault(JSONArray())
        val pending = LinkedHashMap<String, JSONObject>()
        for (index in 0 until stored.length()) {
            val event = stored.optJSONObject(index) ?: continue
            val id = event.optString("event_id")
            if (id.isNotBlank()) pending[id] = event
        }
        for (index in 0 until fresh.length()) {
            val event = fresh.optJSONObject(index) ?: continue
            val id = event.optString("event_id")
            if (id.isNotBlank()) pending[id] = event
        }
        while (pending.size > MAX_PENDING) {
            val oldest = pending.keys.firstOrNull() ?: break
            pending.remove(oldest)
        }
        val saved = JSONArray()
        pending.values.forEach { saved.put(it) }
        prefs.edit().putString(KEY, saved.toString()).putInt("pending_event_count", pending.size).apply()

        val batch = JSONArray()
        pending.values.take(BATCH_SIZE).forEach { batch.put(it) }
        return batch
    }

    @Synchronized
    fun acknowledge(context: Context, acknowledgedIds: JSONArray) {
        val acknowledged = HashSet<String>()
        for (index in 0 until acknowledgedIds.length()) {
            acknowledgedIds.optString(index).takeIf { it.isNotBlank() }?.let(acknowledged::add)
        }
        if (acknowledged.isEmpty()) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stored = runCatching { JSONArray(prefs.getString(KEY, "[]") ?: "[]") }.getOrDefault(JSONArray())
        val remaining = JSONArray()
        for (index in 0 until stored.length()) {
            val event = stored.optJSONObject(index) ?: continue
            if (!acknowledged.contains(event.optString("event_id"))) remaining.put(event)
        }
        prefs.edit().putString(KEY, remaining.toString()).putInt("pending_event_count", remaining.length()).apply()
    }
}

class DeviceTelemetryWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        return try {
            val token = IkarBase44DeviceSession.readToken(applicationContext)
                ?: run {
                    recordFailure("Appairage Base44 requis depuis le tableau de bord.")
                    return Result.failure()
                }
            val payload = DeviceTelemetryCollector.payload(applicationContext)
                .put("device_id", IkarBase44DeviceSession.deviceId(applicationContext))
            val freshEvents = payload.optJSONArray("events") ?: JSONArray()
            payload.put("events", DeviceTelemetryQueue.mergeAndGetBatch(applicationContext, freshEvents))
            val endpoint = BuildConfig.BASE44_API_BASE_URL.trimEnd('/') + "/api/device-telemetry"
            val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 12_000
                readTimeout = 15_000
                doOutput = true
                setRequestProperty("Authorization", "Bearer $token")
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
            }
            try {
                connection.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
                val status = connection.responseCode
                val stream = if (status in 200..299) connection.inputStream else connection.errorStream
                val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                val response = runCatching { JSONObject(responseText) }.getOrElse { JSONObject() }
                if (status in 200..299 && response.optBoolean("ok", false)) {
                    DeviceTelemetryQueue.acknowledge(
                        applicationContext,
                        response.optJSONArray("acknowledged_event_ids") ?: JSONArray()
                    )
                    val pendingCount = applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                        .getInt("pending_event_count", 0)
                    applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                        .putLong("last_success_at", System.currentTimeMillis())
                        .putString("last_status", "Synchronisation Base44 réussie · $pendingCount événement(s) en attente.")
                        .putString("last_device_id", response.optString("device_id"))
                        .apply()
                    Result.success()
                } else {
                    val message = response.optString("error").ifBlank { "HTTP $status" }
                    recordFailure(message)
                    if (status == 429 || status >= 500 || status == 0) Result.retry() else Result.failure()
                }
            } finally {
                connection.disconnect()
            }
        } catch (error: Exception) {
            recordFailure(error.message ?: error.javaClass.simpleName)
            Result.retry()
        }
    }

    private fun recordFailure(message: String) {
        applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("last_status", "Synchronisation Base44 en attente : ${message.take(240)}")
            .putLong("last_attempt_at", System.currentTimeMillis())
            .apply()
    }

    private companion object {
        const val PREFS = "ikar_base44_telemetry"
    }
}
