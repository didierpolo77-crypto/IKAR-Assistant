package com.ikar.assistant.security

import android.content.Context
import android.os.StatFs
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.ZipInputStream

object YaraForgeRulesStatus {
    private const val PREFS = "ikar_yara_forge"
    fun status(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("status", "Base YARA Forge non encore téléchargée.") ?: "Base YARA Forge non encore téléchargée."
    fun version(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("version", "") ?: ""
    fun ruleFileCount(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt("rule_files", 0)
    fun ruleCount(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt("rule_count", 0)
    fun stringCount(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt("string_count", 0)
    fun updatedAt(context: Context): Long =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("updated_at", 0L)
}

object YaraForgeRulesScheduler {
    private const val PERIODIC_WORK = "ikar_yara_forge_daily_update"
    private const val IMMEDIATE_WORK = "ikar_yara_forge_initial_update"

    fun enable(context: Context) {
        val constraints = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        val request = PeriodicWorkRequestBuilder<YaraForgeUpdateWorker>(24, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            PERIODIC_WORK, ExistingPeriodicWorkPolicy.UPDATE, request
        )
    }

    fun updateNow(context: Context) {
        val constraints = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        val request = OneTimeWorkRequestBuilder<YaraForgeUpdateWorker>()
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(IMMEDIATE_WORK, ExistingWorkPolicy.KEEP, request)
    }
}

class YaraForgeUpdateWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {
    companion object {
        private const val PREFS = "ikar_yara_forge"
        private const val RELEASE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
        private const val ASSET_NAME = "yara-forge-rules-full.zip"
        // Keep free space for Android and IKAR; this is a disk-safety reserve, not a database-size cap.
        private const val RESERVED_FREE_BYTES = 64L * 1024L * 1024L
    }

    override suspend fun doWork(): Result {
        val root = File(applicationContext.filesDir, "ikar-yara").apply { mkdirs() }
        val archive = File(root, "yara-forge-rules-full.zip")
        val staging = File(root, "rules.staging")
        var activated = false
        return try {
            NativeYaraEngine.initialize()
            val release = fetchJson(RELEASE_API)
            val tag = release.optString("tag_name")
            if (tag.isBlank() || !tag.matches(Regex("[0-9]{8}"))) {
                return fail("Réponse YARA Forge invalide : version absente.")
            }

            val prefs = applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val activeRules = NativeYaraEngine.rulesDirectory(applicationContext)
            if (prefs.getString("version", "") == tag &&
                activeRules.walkTopDown().any { it.isFile && (it.extension.equals("yar", true) || it.extension.equals("yara", true)) }
            ) {
                prefs.edit().putString("status", "Base YARA Forge déjà à jour ($tag).").apply()
                return Result.success()
            }

            val assets = release.optJSONArray("assets") ?: return fail("Aucun paquet dans la publication YARA Forge.")
            var selected: JSONObject? = null
            for (index in 0 until assets.length()) {
                val candidate = assets.optJSONObject(index) ?: continue
                if (candidate.optString("name") == ASSET_NAME) { selected = candidate; break }
            }
            val asset = selected ?: return fail("Paquet YARA Forge Full introuvable.")
            val downloadUrl = asset.optString("browser_download_url")
            val expectedDigest = asset.optString("digest").removePrefix("sha256:").lowercase(Locale.ROOT)
            val expectedSize = asset.optLong("size", -1L)
            if (!downloadUrl.startsWith("https://github.com/YARAHQ/yara-forge/releases/download/") ||
                !expectedDigest.matches(Regex("[a-f0-9]{64}")) || expectedSize <= 0L
            ) return fail("Métadonnées du paquet YARA Forge refusées.")

            if (staging.exists()) staging.deleteRecursively()
            if (archive.exists()) archive.delete()
            downloadArchive(downloadUrl, archive, expectedSize, expectedDigest)
            if (!staging.mkdirs()) return fail("Impossible de créer le dossier temporaire des règles.")

            val extracted = extractRules(archive, staging)
            if (extracted <= 0) return fail("Le paquet YARA Forge ne contient aucune règle exploitable.")

            // Keep IKAR's own starter detections alongside the downloaded community rules.
            var localRules = File(staging, "ikar-local-rules.yar")
            if (localRules.exists()) localRules = File(staging, "ikar-local-rules-internal.yar")
            applicationContext.assets.open("ikar-yara/local-rules.yar").use { input ->
                FileOutputStream(localRules).use { output -> input.copyTo(output) }
            }

            val validation = NativeYaraEngine.validateRulesDirectory(staging)
            if (!validation.startsWith("OK:")) {
                return fail("Règles YARA Forge rejetées par libyara : " + validation.removePrefix("ERROR:"))
            }
            if (!NativeYaraEngine.activateRulesDirectory(applicationContext, staging)) {
                return fail("Impossible d'activer la nouvelle base ; l'ancienne base est conservée.")
            }
            activated = true

            val validationStats = validation.removePrefix("OK:").split(":")
            val validatedFiles = validationStats.getOrNull(0)?.toIntOrNull() ?: extracted
            val validatedRules = validationStats.getOrNull(1)?.toIntOrNull() ?: 0
            val validatedStrings = validationStats.getOrNull(2)?.toIntOrNull() ?: 0
            prefs.edit()
                .putString("version", tag)
                .putInt("rule_files", validatedFiles)
                .putInt("rule_count", validatedRules)
                .putInt("string_count", validatedStrings)
                .putLong("updated_at", System.currentTimeMillis())
                .putString("sha256", expectedDigest)
                .putString("status", "YARA Forge $tag : $validatedRules règles, $validatedStrings chaînes, $validatedFiles fichiers validés par libyara.")
                .apply()
            Result.success()
        } catch (error: java.io.IOException) {
            applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString("status", "Mise à jour YARA Forge interrompue : réseau ou espace disque insuffisant.").apply()
            Result.retry()
        } catch (error: Exception) {
            fail("Mise à jour YARA Forge non appliquée : " + (error.message ?: error.javaClass.simpleName))
        } finally {
            archive.delete()
            if (!activated && staging.exists()) staging.deleteRecursively()
        }
    }

    private fun fetchJson(endpoint: String): JSONObject {
        val bytes = requestBytes(endpoint, 1_500_000)
        return JSONObject(bytes.toString(Charsets.UTF_8))
    }

    private fun downloadArchive(endpoint: String, destination: File, expectedSize: Long, expectedDigest: String) {
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 20_000
            readTimeout = 60_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/octet-stream")
            setRequestProperty("User-Agent", "IKAR-Assistant-Android-YaraUpdater")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        try {
            val status = connection.responseCode
            if (status !in 200..299) throw java.io.IOException("HTTP $status")
            val contentLength = connection.getHeaderField("Content-Length")?.toLongOrNull() ?: -1L
            if (contentLength >= 0L && contentLength != expectedSize) {
                throw java.io.IOException("Taille annoncée différente des métadonnées GitHub")
            }
            if (StatFs(destination.parentFile!!.absolutePath).availableBytes < expectedSize + RESERVED_FREE_BYTES) {
                throw java.io.IOException("Espace libre insuffisant pour télécharger la base sans saturer le téléphone")
            }
            var total = 0L
            connection.inputStream.use { input ->
                FileOutputStream(destination).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > expectedSize) throw java.io.IOException("Le téléchargement dépasse la taille publiée")
                        digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
            }
            if (total != expectedSize) throw java.io.IOException("Téléchargement incomplet : taille différente de la publication")
            val actualDigest = digest.digest().joinToString("") { "%02x".format(it) }
            if (actualDigest != expectedDigest) throw java.io.IOException("Empreinte SHA-256 du paquet YARA Forge incorrecte")
        } finally {
            connection.disconnect()
        }
    }

    private fun requestBytes(endpoint: String, limit: Int): ByteArray {
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 20_000
            readTimeout = 45_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/vnd.github+json, application/octet-stream")
            setRequestProperty("User-Agent", "IKAR-Assistant-Android-YaraUpdater")
            setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
        }
        try {
            val status = connection.responseCode
            if (status !in 200..299) throw java.io.IOException("HTTP $status")
            val output = ByteArrayOutputStream()
            connection.inputStream.use { input ->
                val buffer = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > limit) throw java.io.IOException("Taille maximale dépassée")
                    output.write(buffer, 0, count)
                }
            }
            return output.toByteArray()
        } finally {
            connection.disconnect()
        }
    }

    private fun extractRules(archive: File, destination: File): Int {
        val rootPath = destination.canonicalPath + File.separator
        var ruleFiles = 0
        ZipInputStream(BufferedInputStream(archive.inputStream())).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val rawName = entry.name.replace('\\', '/')
                val parts = rawName.trimEnd('/').split('/')
                if (rawName.startsWith("/") || parts.any { it == ".." || it.isBlank() }) {
                    throw java.io.IOException("Chemin dangereux dans l'archive")
                }
                if (entry.isDirectory) {
                    val directory = File(destination, rawName)
                    if (!directory.canonicalPath.startsWith(rootPath)) throw java.io.IOException("Dossier d'archive hors destination")
                    directory.mkdirs()
                    zip.closeEntry()
                    continue
                }
                val extension = rawName.substringAfterLast('.', "").lowercase(Locale.ROOT)
                val baseName = rawName.substringAfterLast('/').uppercase(Locale.ROOT)
                val accepted = extension in setOf("yar", "yara", "inc", "txt", "md", "json", "yml", "yaml", "license", "licence", "toml") ||
                    baseName in setOf("LICENSE", "COPYING", "NOTICE", "AUTHORS")
                if (!accepted) { zip.closeEntry(); continue }
                val target = File(destination, rawName)
                if (!target.canonicalPath.startsWith(rootPath)) throw java.io.IOException("Sortie d'archive hors dossier")
                target.parentFile?.mkdirs()
                FileOutputStream(target).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = zip.read(buffer)
                        if (count < 0) break
                        // Stop only when the device's real free-space reserve is reached; there is no fixed rule/size ceiling.
                        if (StatFs(destination.absolutePath).availableBytes < RESERVED_FREE_BYTES) {
                            throw java.io.IOException("Espace libre insuffisant pendant l'extraction YARA Forge")
                        }
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
                if (extension == "yar" || extension == "yara") ruleFiles++
                zip.closeEntry()
            }
        }
        return ruleFiles
    }

    private fun fail(message: String): Result {
        applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString("status", message.take(300)).apply()
        return Result.failure()
    }
}
