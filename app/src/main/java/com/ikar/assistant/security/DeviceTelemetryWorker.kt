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
import java.net.URLEncoder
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

private object IkarFirebaseSession {
    private const val PREFS = "ikar_ai_connection"
    private const val REFRESH_TOKEN_KEY = "encrypted_firebase_refresh_token"
    private const val KEY_ALIAS = "ikar_ai_api_token_v1"
    private const val SIGN_UP_URL = "https://identitytoolkit.googleapis.com/v1/accounts:signUp"
    private const val REFRESH_URL = "https://securetoken.googleapis.com/v1/token"

    fun idToken(context: Context): String {
        val apiKey = BuildConfig.FIREBASE_WEB_API_KEY.trim()
        check(apiKey.isNotBlank()) { "FIREBASE_WEB_API_KEY absente de cette compilation." }
        val refreshToken = readRefreshToken(context)
        val response = if (refreshToken.isNullOrBlank()) {
            request(
                "$SIGN_UP_URL?key=$apiKey",
                JSONObject().put("returnSecureToken", true).toString(),
                "application/json; charset=utf-8"
            )
        } else {
            val form = "grant_type=refresh_token&refresh_token=" +
                URLEncoder.encode(refreshToken, "UTF-8")
            try {
                request("$REFRESH_URL?key=$apiKey", form, "application/x-www-form-urlencoded; charset=utf-8")
            } catch (error: Exception) {
                val message = error.message.orEmpty()
                if (!message.contains("INVALID_REFRESH_TOKEN", true) &&
                    !message.contains("TOKEN_EXPIRED", true) &&
                    !message.contains("USER_NOT_FOUND", true)
                ) throw error
                request(
                    "$SIGN_UP_URL?key=$apiKey",
                    JSONObject().put("returnSecureToken", true).toString(),
                    "application/json; charset=utf-8"
                )
            }
        }

        val idToken = response.optString("idToken").ifBlank { response.optString("id_token") }
        val nextRefreshToken = response.optString("refreshToken").ifBlank { response.optString("refresh_token") }
        check(idToken.isNotBlank() && nextRefreshToken.isNotBlank()) {
            "Firebase n'a pas retourné les jetons de session attendus."
        }
        saveRefreshToken(context, nextRefreshToken)
        return idToken
    }

    private fun request(url: String, body: String, contentType: String): JSONObject {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            doOutput = true
            setRequestProperty("Content-Type", contentType)
            setRequestProperty("Accept", "application/json")
        }
        try {
            connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = runCatching { JSONObject(responseText) }.getOrElse { JSONObject() }
            if (status !in 200..299) {
                val detail = json.optJSONObject("error")?.optString("message").orEmpty()
                throw IllegalStateException(detail.ifBlank { "Firebase HTTP $status" })
            }
            return json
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

    private fun readRefreshToken(context: Context): String? {
        val encoded = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(REFRESH_TOKEN_KEY, null) ?: return null
        return runCatching {
            val payload = Base64.decode(encoded, Base64.NO_WRAP)
            require(payload.size > 12)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, payload.copyOfRange(0, 12)))
            String(cipher.doFinal(payload.copyOfRange(12, payload.size)), Charsets.UTF_8)
        }.getOrNull()
    }

    private fun saveRefreshToken(context: Context, token: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val encrypted = cipher.iv + cipher.doFinal(token.toByteArray(Charsets.UTF_8))
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(REFRESH_TOKEN_KEY, Base64.encodeToString(encrypted, Base64.NO_WRAP))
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
        val policyGateInstalled = runCatching { HevNativeFlowCallback.isPolicyGateInstalled() }.getOrDefault(false)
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
                .put("web_shield", firewallRunning && policyGateInstalled)
                .put("download_monitoring", securityPrefs.getBoolean("folder_monitoring_enabled", false))
                .put("notification_monitoring", notificationPrefs.getBoolean("listener_connected", false))
                .put("background_monitoring", scanFrequency != "onDemand"))
            .put("yara_database_version", YaraForgeRulesStatus.version(context))
            .put("yara_signature_count", (yara["signatureCount"] as? Number)?.toLong() ?: 0L)
            .put("urlhaus_count", runCatching { ThreatIntelStore.indicatorCount(context) }.getOrDefault(0))
            .put("threatfox_count", runCatching { ThreatFoxStore.count(context) }.getOrDefault(0))
            .put("malwarebazaar_count", runCatching { MalwareBazaarIntelStore.count(context) }.getOrDefault(0))
            .put("reported_at", Instant.now().toString())

        isoTime((yara["updatedAt"] as? Number)?.toLong() ?: 0L)?.let { device.put("yara_last_sync_at", it) }
        isoTime(runCatching { ThreatIntelStore.lastUpdatedAt(context) }.getOrDefault(0L))
            ?.let { device.put("urlhaus_last_sync_at", it) }
        isoTime(runCatching { ThreatFoxStore.lastSync(context) }.getOrDefault(0L))
            ?.let { device.put("threatfox_last_sync_at", it) }
        isoTime(runCatching { MalwareBazaarIntelStore.lastSuccessfulSync(context) }.getOrDefault(0L))
            ?.let { device.put("malwarebazaar_last_sync_at", it) }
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
                .put("event_type", if (allowed) "network_allowed" else "network_blocked")
                .put("severity", if (allowed) "info" else "medium")
                .put("title", "$app · ${if (allowed) "Connexion autorisée" else "Connexion bloquée"}")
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

class DeviceTelemetryWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        return try {
            val token = IkarFirebaseSession.idToken(applicationContext)
            val payload = DeviceTelemetryCollector.payload(applicationContext)
            val connection = (URL(ENDPOINT).openConnection() as HttpURLConnection).apply {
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
                    applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                        .putLong("last_success_at", System.currentTimeMillis())
                        .putString("last_status", "Synchronisation Base44 réussie.")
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
        const val ENDPOINT = "https://ikar-cloudflare-worker-v4gl.vercel.app/api/v1/device-telemetry"
        const val PREFS = "ikar_base44_telemetry"
    }
}
