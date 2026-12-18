package com.ikar.assistant.security

import android.content.Context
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
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

object WebReputationScheduler {
    private const val PERIODIC = "ikar_web_reputation_daily"
    private const val INITIAL = "ikar_web_reputation_initial"

    fun enable(context: Context) {
        val request = PeriodicWorkRequestBuilder<WebReputationUpdateWorker>(24, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request
        )
    }

    fun updateNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<WebReputationUpdateWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.MINUTES)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(INITIAL, ExistingWorkPolicy.KEEP, request)
    }
}

/**
 * Downloads active phishing and malware-domain feeds. Each raw Git object is
 * checked against the SHA-1 blob ID returned by GitHub's Contents API before
 * parsing or publishing. Downloads are streamed to disk; failed feeds never
 * replace their last known-good local source snapshot.
 */
class WebReputationUpdateWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    private data class Feed(
        val source: String,
        val category: String,
        val apiUrl: String,
        val validityDays: Int = 3,
    )

    companion object {
        private const val MAX_FEED_BYTES = 32L * 1024L * 1024L
        private const val CONNECT_TIMEOUT_MS = 20_000
        private const val READ_TIMEOUT_MS = 45_000
        private val FEEDS = listOf(
            Feed(
                "Phishing.Database",
                "PHISHING",
                "https://api.github.com/repos/Phishing-Database/Phishing.Database/contents/phishing-domains-ACTIVE.txt?ref=master"
            ),
            Feed(
                "PhishDestroy Primary Active",
                "PHISHING_SCAM",
                "https://api.github.com/repos/phishdestroy/destroylist/contents/rootlist/formats/primary_active/hosts.txt?ref=main"
            ),
            Feed(
                "Phishunt",
                "PHISHING_SCAM",
                "https://api.github.com/repos/0xDanielLopez/phishunt-feed/contents/feed.txt?ref=main"
            ),
            Feed(
                "Spider Dragline",
                "DECEPTIVE_DOWNLOAD_SCAM",
                "https://api.github.com/repos/spider-rs/dragline/contents/dist/domains.txt?ref=main",
                validityDays = 7
            )
        )
    }

    override suspend fun doWork(): Result {
        val staging = File(applicationContext.cacheDir, "web-reputation-stage").apply {
            deleteRecursively()
            mkdirs()
        }
        var successCount = 0
        val failures = mutableListOf<String>()
        try {
            WebReputationStore.setUpdateStatus(applicationContext, "Vérification des sources de réputation Web…")
            FEEDS.forEachIndexed { index, feed ->
                try {
                    val metadata = readGitHubMetadata(feed.apiUrl)
                    val expectedSha = metadata.optString("sha").lowercase(Locale.ROOT)
                    val expectedSize = metadata.optLong("size", -1L)
                    val rawUrl = metadata.optString("download_url")
                    require(expectedSha.matches(Regex("[a-f0-9]{40}"))) { "Identifiant Git invalide." }
                    require(expectedSize in 1..MAX_FEED_BYTES) { "Taille de flux hors plage autorisée." }
                    require(rawUrl.startsWith("https://raw.githubusercontent.com/")) {
                        "URL brute non reconnue."
                    }

                    val file = File(staging, "feed-$index.txt")
                    val actualSha = downloadAndVerifyGitBlob(rawUrl, file, expectedSize)
                    require(actualSha == expectedSha) { "Empreinte Git SHA-1 différente du manifeste." }
                    val domains = parseDomains(file)
                    require(domains.size >= 10) { "Flux trop petit ou format inattendu : ${domains.size} domaines." }

                    val count = WebReputationStore.replaceSourceSnapshot(
                        applicationContext,
                        source = feed.source,
                        category = feed.category,
                        rawDomains = domains,
                        digest = actualSha,
                        validityDays = feed.validityDays
                    )
                    successCount++
                    WebReputationStore.setUpdateStatus(
                        applicationContext,
                        "Source ${feed.source} vérifiée et actualisée : $count domaines."
                    )
                } catch (error: Exception) {
                    failures += "${feed.source}: ${error.message ?: error.javaClass.simpleName}"
                }
            }

            if (successCount == 0) {
                WebReputationStore.setUpdateStatus(
                    applicationContext,
                    "Échec de mise à jour : ${failures.joinToString(" | ")}"
                )
                return Result.retry()
            }

            // Refresh active AdGuard filters when the DNS engine is running.
            val reload = runCatching { IkarDnsProxyEngine.reloadFilters(applicationContext) }
            if (reload.isFailure && IkarDnsProxyEngine.isRunning()) {
                WebReputationStore.setUpdateStatus(
                    applicationContext,
                    "Base téléchargée, mais rechargement du moteur DNS impossible : ${reload.exceptionOrNull()?.message}"
                )
                return Result.retry()
            }

            val summary = WebReputationStore.status(applicationContext)
            val count = summary["domainCount"] ?: 0
            WebReputationStore.setUpdateStatus(
                applicationContext,
                if (failures.isEmpty()) "Mise à jour terminée : $count domaines actifs, empreintes vérifiées."
                else "Mise à jour partielle : $count domaines actifs. ${failures.joinToString(" | ")}"
            )
            return if (failures.isEmpty()) Result.success() else Result.retry()
        } catch (error: Exception) {
            WebReputationStore.setUpdateStatus(
                applicationContext,
                "Synchronisation différée : ${error.message ?: error.javaClass.simpleName}"
            )
            return Result.retry()
        } finally {
            staging.deleteRecursively()
        }
    }

    private fun readGitHubMetadata(url: String): JSONObject {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "IKAR-Assistant-WebShield")
        }
        try {
            val status = connection.responseCode
            if (status !in 200..299) throw java.io.IOException("GitHub API HTTP $status")
            val body = BoundedResponseReader.readUtf8(connection.inputStream, 256 * 1024, "GitHub metadata")
            return JSONObject(body)
        } finally {
            connection.disconnect()
        }
    }

    private fun downloadAndVerifyGitBlob(rawUrl: String, output: File, expectedSize: Long): String {
        val connection = (URL(rawUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "IKAR-Assistant-WebShield")
            setRequestProperty("Accept", "text/plain")
        }
        try {
            val status = connection.responseCode
            if (status !in 200..299) throw java.io.IOException("Flux HTTP $status")
            val contentLength = connection.contentLengthLong
            if (contentLength >= 0 && contentLength != expectedSize) {
                throw java.io.IOException("Taille HTTP incohérente avec GitHub.")
            }
            val digest = MessageDigest.getInstance("SHA-1")
            digest.update("blob $expectedSize\u0000".toByteArray(Charsets.US_ASCII))
            var total = 0L
            connection.inputStream.use { input ->
                FileOutputStream(output, false).use { file ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        total += read
                        if (total > MAX_FEED_BYTES || total > expectedSize) {
                            throw java.io.IOException("Flux trop volumineux ou tronqué.")
                        }
                        digest.update(buffer, 0, read)
                        file.write(buffer, 0, read)
                    }
                    file.fd.sync()
                }
            }
            if (total != expectedSize) throw java.io.IOException("Taille téléchargée incomplète.")
            return digest.digest().joinToString("") { "%02x".format(it) }
        } finally {
            connection.disconnect()
        }
    }

    private fun parseDomains(file: File): Set<String> {
        val result = LinkedHashSet<String>()
        val adblockRule = Regex("^\\|\\|([A-Za-z0-9.-]+)\\^")
        BufferedReader(InputStreamReader(FileInputStream(file), Charsets.UTF_8), 64 * 1024).use { reader ->
            while (true) {
                val raw = reader.readLine() ?: break
                val line = raw.trim().removePrefix("\uFEFF")
                if (line.isBlank() || line.startsWith("!") || line.startsWith("#") ||
                    line.startsWith("[") || line.startsWith("@@")
                ) continue

                val adblock = adblockRule.find(line)?.groupValues?.getOrNull(1)
                val tokens = line.split(Regex("\\s+"))
                val candidate = when {
                    adblock != null -> adblock
                    tokens.size >= 2 && (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1" ||
                        tokens[0] == "::" || tokens[0] == "::1") -> tokens[1]
                    tokens.size == 1 && (tokens[0].startsWith("0.0.0.0") ||
                        tokens[0].startsWith("127.0.0.1") || tokens[0].startsWith("::1")) -> null
                    tokens.size == 1 && (tokens[0].startsWith("http://", true) ||
                        tokens[0].startsWith("https://", true)) ->
                        runCatching { java.net.URI(tokens[0]).host }.getOrNull()
                    tokens.size == 1 -> tokens[0].substringBefore('/')
                    else -> null
                } ?: continue

                WebReputationStore.normalizeDomain(candidate)?.let { result.add(it) }
            }
        }
        return result
    }}
