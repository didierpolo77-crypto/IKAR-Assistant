package com.ikar.assistant.security

import android.content.Context
import androidx.work.BackoffPolicy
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
import java.io.FileInputStream
import java.net.HttpURLConnection
import java.net.UnknownHostException
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.ZipInputStream

internal object YaraRuleInventory {
    fun isRuleFile(file: File): Boolean =
        file.isFile && (file.extension.equals("yar", true) || file.extension.equals("yara", true))

    fun isForgeRuleFile(file: File): Boolean =
        isRuleFile(file) && !file.name.startsWith("ikar-", ignoreCase = true)

    fun files(directory: File): List<File> =
        directory.walkTopDown().filter(::isRuleFile).toList()
}

object YaraForgeRulesStatus {
    private const val PREFS = "ikar_yara_forge"
    fun status(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("status", "Base YARA Forge non encore téléchargée.") ?: "Base YARA Forge non encore téléchargée."
    fun version(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("version", "") ?: ""
    fun ruleFileCount(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt("rule_files", 0)

    fun diagnostic(context: Context): Map<String, Any> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val engineAvailable = NativeYaraEngine.isAvailable()
        val directory = runCatching { NativeYaraEngine.rulesDirectory(context) }.getOrNull()
        val ruleFiles = directory?.let(YaraRuleInventory::files).orEmpty()
        val actualRuleFiles = ruleFiles.size
        val forgeRuleFiles = ruleFiles.count(YaraRuleInventory::isForgeRuleFile)
        val localRuleFiles = actualRuleFiles - forgeRuleFiles
        val archivePresent = File(context.filesDir, "ikar-yara/yara-forge-full.download").isFile
        val version = prefs.getString("version", "").orEmpty()
        val updatedAt = prefs.getLong("updated_at", 0L)
        val archiveBytes = prefs.getLong("archive_bytes", 0L)
        val expandedBytes = prefs.getLong("expanded_bytes", 0L)
        val digest = prefs.getString("sha256", "").orEmpty()
        val signatureCount = prefs.getLong("signature_count", 0L)
        val decompressed = version.isNotBlank() && forgeRuleFiles > 0
        val installed = decompressed && signatureCount > 0L && engineAvailable
        return mapOf(
            "installed" to installed,
            "version" to version,
            "status" to status(context),
            "engineAvailable" to engineAvailable,
            "ruleFilesOnDisk" to actualRuleFiles,
            "forgeRuleFilesOnDisk" to forgeRuleFiles,
            "localRuleFilesOnDisk" to localRuleFiles,
            "archivePresent" to archivePresent,
            "decompressed" to decompressed,
            "validatedRuleFiles" to ruleFileCount(context),
            "signatureCount" to signatureCount,
            "updatedAt" to updatedAt,
            "archiveBytes" to archiveBytes,
            "expandedBytes" to expandedBytes,
            "sha256" to digest
        )
    }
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
            // A connected network does not guarantee that DNS/GitHub is reachable.
            // Retry transient failures without replacing or deleting the active database.
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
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
        // Reserve space for app operation and filesystem metadata; limits scale with free storage.
        private const val RESERVED_FREE_BYTES = 32L * 1024L * 1024L
    }

    override suspend fun doWork(): Result {
        return try {
            if (!NativeYaraEngine.isAvailable()) {
                return fail("Moteur libyara natif indisponible : téléchargement Full annulé pour éviter une base non validable.")
            }
            val release = fetchJson(RELEASE_API)
            val tag = release.optString("tag_name")
            if (tag.isBlank() || !tag.matches(Regex("[0-9]{8}"))) {
                return fail("Réponse YARA Forge invalide : version absente.")
            }

            val prefs = applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val activeRules = NativeYaraEngine.rulesDirectory(applicationContext)
            val activeForgeFiles = YaraRuleInventory.files(activeRules).count(YaraRuleInventory::isForgeRuleFile)
            if (prefs.getString("version", "") == tag && activeForgeFiles > 0 &&
                prefs.getLong("signature_count", 0L) > 0L
            ) {
                val validation = NativeYaraEngine.validateRulesDirectory(activeRules)
                if (!validation.startsWith("OK:")) return fail("Base YARA Forge existante non recompilable : " + validation.removePrefix("ERROR:"))
                val parts = validation.removePrefix("OK:").split(':')
                val files = parts.getOrNull(0)?.toIntOrNull() ?: 0
                val signatures = parts.getOrNull(1)?.toLongOrNull() ?: 0L
                if (files <= 0 || signatures <= 0L) return fail("Le comptage réel des règles YARA est indisponible.")
                prefs.edit().putInt("rule_files", files).putLong("signature_count", signatures)
                    .putString("status", "Base YARA Forge déjà à jour ($tag) : $signatures signatures compilées dans $files fichiers.")
                    .apply()
                return Result.success()
            }

            val assets = release.optJSONArray("assets") ?: return fail("Aucun paquet dans la publication YARA Forge.")
            var asset: JSONObject? = null
            for (index in 0 until assets.length()) {
                val candidate = assets.optJSONObject(index) ?: continue
                if (candidate.optString("name") == ASSET_NAME) { asset = candidate; break }
            }
            val selected = asset ?: return fail("Paquet YARA Forge Full introuvable.")
            val downloadUrl = selected.optString("browser_download_url")
            val expectedDigest = selected.optString("digest").removePrefix("sha256:").lowercase(Locale.ROOT)
            val expectedSize = selected.optLong("size", -1L)
            if (!downloadUrl.startsWith("https://github.com/YARAHQ/yara-forge/releases/download/") ||
                !expectedDigest.matches(Regex("[a-f0-9]{64}")) ||
                expectedSize <= 0
            ) return fail("Métadonnées du paquet YARA Forge refusées.")

            val root = File(applicationContext.filesDir, "ikar-yara").apply { mkdirs() }
            // No fixed archive ceiling: derive the download budget from current free storage.
            val freeBeforeDownload = root.usableSpace
            val archiveBudget = (freeBeforeDownload - RESERVED_FREE_BYTES) / 2L
            if (archiveBudget <= 0L || expectedSize > archiveBudget) {
                return fail("Espace libre insuffisant pour télécharger la base YARA Forge sans saturer le téléphone.")
            }
            val archive = File(root, "yara-forge-full.download")
            val staging = File(root, "rules.staging")
            val downloaded = downloadToFile(downloadUrl, archive, archiveBudget)
            if (downloaded.first != expectedSize) {
                archive.delete()
                return fail("Taille du paquet YARA Forge incorrecte.")
            }
            val actualDigest = downloaded.second
            if (actualDigest != expectedDigest) {
                archive.delete()
                return fail("Empreinte SHA-256 du paquet YARA Forge incorrecte.")
            }
            if (staging.exists()) staging.deleteRecursively()
            if (!staging.mkdirs()) return fail("Impossible de créer le dossier temporaire des règles.")

            // Bound ZIP expansion by actual free storage, not an arbitrary rule/size ceiling.
            val expansionBudget = (root.usableSpace - RESERVED_FREE_BYTES).coerceAtLeast(0L)
            if (expansionBudget <= 0L) {
                archive.delete()
                staging.deleteRecursively()
                return fail("Espace libre insuffisant pour décompresser la base YARA Forge.")
            }
            val extracted = try { extractRules(archive, staging, expansionBudget) } finally { archive.delete() }
            if (extracted <= 0) {
                staging.deleteRecursively()
                return fail("Le paquet YARA Forge ne contient aucune règle exploitable.")
            }

            // Keep IKAR's own starter detections alongside the downloaded community rules.
            var localRules = File(staging, "ikar-local-rules.yar")
            if (localRules.exists()) localRules = File(staging, "ikar-local-rules-internal.yar")
            applicationContext.assets.open("ikar-yara/local-rules.yar").use { input ->
                FileOutputStream(localRules).use { output -> input.copyTo(output) }
            }

            val expandedBytes = directoryBytes(staging)
            val validation = NativeYaraEngine.validateRulesDirectory(staging)
            if (!validation.startsWith("OK:")) {
                staging.deleteRecursively()
                return fail("Règles YARA Forge rejetées par libyara : " + validation.removePrefix("ERROR:"))
            }
            // Parse and validate counts BEFORE swapping the active directory.
            val validationParts = validation.removePrefix("OK:").split(':')
            val validatedFiles = validationParts.getOrNull(0)?.toIntOrNull()
                ?: run {
                    staging.deleteRecursively()
                    return fail("libyara n'a pas fourni le nombre réel de fichiers compilés.")
                }
            val signatureCount = validationParts.getOrNull(1)?.toLongOrNull()
                ?: run {
                    staging.deleteRecursively()
                    return fail("libyara n'a pas fourni le nombre réel de signatures compilées.")
                }
            if (validatedFiles <= 0 || signatureCount <= 0L) {
                staging.deleteRecursively()
                return fail("La base validée ne contient aucun fichier ou aucune règle YARA compilée.")
            }
            if (!NativeYaraEngine.activateRulesDirectory(applicationContext, staging)) {
                staging.deleteRecursively()
                return fail("Impossible d'activer la nouvelle base ; l'ancienne base est conservée.")
            }
            prefs.edit()
                .putString("version", tag)
                .putInt("rule_files", validatedFiles)
                .putLong("signature_count", signatureCount)
                .putLong("updated_at", System.currentTimeMillis())
                .putString("sha256", actualDigest)
                .putLong("archive_bytes", downloaded.first)
                .putLong("expanded_bytes", expandedBytes)
                .putString("status", "Base YARA Forge $tag validée par libyara : $validatedFiles fichiers contenant $signatureCount signatures compilées, " + (expandedBytes / (1024L * 1024L)) + " Mio décompressés.")
                .apply()
            Result.success()
        } catch (error: UnknownHostException) {
            applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString("status", "DNS/GitHub temporairement inaccessible (api.github.com). La base YARA locale reste active ; nouvelle tentative automatique avec délai progressif.").apply()
            Result.retry()
        } catch (error: java.io.IOException) {
            applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putString("status", "Mise à jour YARA Forge interrompue : ${error.localizedMessage ?: "erreur réseau ou fichier"}. La base locale reste active ; nouvelle tentative automatique.").apply()
            Result.retry()
        } catch (error: Exception) {
            fail("Mise à jour YARA Forge non appliquée : " + (error.message ?: error.javaClass.simpleName))
        }
    }

    private fun fetchJson(endpoint: String): JSONObject {
        val bytes = requestBytes(endpoint, 1_500_000)
        return JSONObject(bytes.toString(Charsets.UTF_8))
    }

    /** Small JSON metadata response; the binary rules archive is never buffered in heap. */
    private fun requestBytes(endpoint: String, limit: Int): ByteArray {
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 20_000
            readTimeout = 45_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/vnd.github+json")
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
                    if (total > limit) throw java.io.IOException("Réponse API trop volumineuse")
                    output.write(buffer, 0, count)
                }
            }
            return output.toByteArray()
        } finally {
            connection.disconnect()
        }
    }

    /** Streams the ZIP to disk while calculating SHA-256, avoiding a large ARM32 heap allocation. */
    private fun downloadToFile(endpoint: String, target: File, limit: Long): Pair<Long, String> {
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 20_000
            readTimeout = 60_000
            instanceFollowRedirects = true
            setRequestProperty("Accept", "application/octet-stream")
            setRequestProperty("User-Agent", "IKAR-Assistant-Android-YaraUpdater")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        try {
            val status = connection.responseCode
            if (status !in 200..299) throw java.io.IOException("HTTP $status")
            connection.inputStream.use { input ->
                FileOutputStream(target).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > limit) throw java.io.IOException("Archive YARA Forge supérieure à la limite de stockage autorisée.")
                        digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
            }
            return total to digest.digest().joinToString("") { "%02x".format(it) }
        } catch (error: Exception) {
            target.delete()
            throw error
        } finally {
            connection.disconnect()
        }
    }

    /** Extracts accepted rule/support files from disk using bounded streaming buffers. */
    private fun extractRules(archive: File, destination: File, expansionBudget: Long): Int {
        val rootPath = destination.canonicalPath + File.separator
        var ruleFiles = 0
        var expandedBytes = 0L
        ZipInputStream(BufferedInputStream(FileInputStream(archive))).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val rawName = entry.name.replace('\\', '/')
                if (entry.isDirectory) {
                    val directoryName = rawName.trimEnd('/')
                    if (directoryName.startsWith("/") || directoryName.split('/').any { it == ".." || it.isBlank() }) {
                        throw java.io.IOException("Chemin dangereux dans l'archive")
                    }
                    expandedBytes = drainEntry(zip, expandedBytes, expansionBudget)
                    zip.closeEntry()
                    continue
                }
                if (rawName.startsWith("/") || rawName.split('/').any { it == ".." || it.isBlank() }) {
                    throw java.io.IOException("Chemin dangereux dans l'archive")
                }
                val extension = rawName.substringAfterLast('.', "").lowercase(Locale.ROOT)
                val baseName = rawName.substringAfterLast('/').uppercase(Locale.ROOT)
                val accepted = extension in setOf("yar", "yara", "inc", "txt", "md", "json", "yml", "yaml", "license", "licence", "toml") ||
                    baseName in setOf("LICENSE", "COPYING", "NOTICE", "AUTHORS")
                if (!accepted) {
                    expandedBytes = drainEntry(zip, expandedBytes, expansionBudget)
                    zip.closeEntry()
                    continue
                }
                val target = File(destination, rawName)
                target.parentFile?.mkdirs()
                if (!target.canonicalPath.startsWith(rootPath)) throw java.io.IOException("Sortie d'archive hors dossier")
                FileOutputStream(target).use { output ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val count = zip.read(buffer)
                        if (count < 0) break
                        expandedBytes += count
                        if (expandedBytes > expansionBudget) {
                            throw java.io.IOException("Espace de stockage insuffisant pour terminer la décompression YARA Forge.")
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

    private fun directoryBytes(directory: File): Long =
        directory.walkTopDown().filter { it.isFile }.sumOf { it.length() }

    /** Count decompressed bytes even for ignored ZIP entries to prevent hidden ZIP bombs. */
    private fun drainEntry(zip: ZipInputStream, currentExpandedBytes: Long, expansionBudget: Long): Long {
        var total = currentExpandedBytes
        val buffer = ByteArray(8192)
        while (true) {
            val count = zip.read(buffer)
            if (count < 0) break
            total += count
            if (total > expansionBudget) {
                throw java.io.IOException("Espace de stockage insuffisant pour terminer la décompression YARA Forge.")
            }
        }
        return total
    }

    private fun fail(message: String): Result {
        applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString("status", message.take(300)).apply()
        return Result.failure()
    }
}
