package com.ikar.assistant.security

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.os.StatFs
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
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Independent offline catalogue for the GitHub Actions public-intel mirror.
 * File hashes and CISA CVEs are stored separately. No indicator from this catalogue
 * is an automatic block decision.
 */
data class PublicHashIndicator(
    val algorithm: String,
    val value: String,
    val sources: String,
    val validationStatus: String,
    val family: String?
)

data class PublicCveIndicator(
    val cve: String,
    val vendor: String,
    val product: String,
    val name: String,
    val dateAdded: String,
    val ransomwareUse: String
)

object PublicIntelStore {
    private const val PREFS = "ikar_public_intel"
    private const val DB_NAME = "ikar_public_intel.db"
    @Volatile private var helper: Db? = null

    private class Db(context: Context) : SQLiteOpenHelper(context, DB_NAME, null, 1) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
                """CREATE TABLE hash_indicators (
                    algorithm TEXT NOT NULL,
                    value TEXT NOT NULL,
                    sources TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    family TEXT,
                    PRIMARY KEY(algorithm, value)
                )"""
            )
            db.execSQL("CREATE INDEX index_hash_indicators_value ON hash_indicators(value)")
            db.execSQL(
                """CREATE TABLE cve_indicators (
                    cve TEXT NOT NULL PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    name TEXT NOT NULL,
                    date_added TEXT NOT NULL,
                    ransomware_use TEXT NOT NULL
                )"""
            )
        }
        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
    }

    private fun db(context: Context): SQLiteDatabase {
        val instance = helper ?: synchronized(this) {
            helper ?: Db(context.applicationContext).also { helper = it }
        }
        return instance.writableDatabase
    }

    fun replaceSnapshot(
        context: Context,
        hashes: List<PublicHashIndicator>,
        cves: List<PublicCveIndicator>,
        generatedAt: String
    ) {
        val database = db(context)
        database.beginTransaction()
        try {
            database.delete("hash_indicators", null, null)
            database.delete("cve_indicators", null, null)
            hashes.forEach { item ->
                val row = ContentValues().apply {
                    put("algorithm", item.algorithm)
                    put("value", item.value)
                    put("sources", item.sources)
                    put("validation_status", item.validationStatus)
                    if (item.family == null) putNull("family") else put("family", item.family)
                }
                database.insertOrThrow("hash_indicators", null, row)
            }
            cves.forEach { item ->
                val row = ContentValues().apply {
                    put("cve", item.cve)
                    put("vendor", item.vendor)
                    put("product", item.product)
                    put("name", item.name)
                    put("date_added", item.dateAdded)
                    put("ransomware_use", item.ransomwareUse)
                }
                database.insertOrThrow("cve_indicators", null, row)
            }
            database.setTransactionSuccessful()
        } finally {
            database.endTransaction()
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("generated_at", generatedAt)
            .putInt("hash_count", hashes.size)
            .putInt("cve_count", cves.size)
            .putString("status", "Catalogue local actualisé : ${hashes.size} empreintes uniques et ${cves.size} CVE.")
            .apply()
    }

    fun containsHash(context: Context, algorithm: String, value: String): PublicHashIndicator? {
        val algo = algorithm.lowercase(Locale.ROOT)
        val normalized = value.lowercase(Locale.ROOT)
        if (!validHash(algo, normalized)) return null
        return db(context).rawQuery(
            "SELECT algorithm, value, sources, validation_status, family FROM hash_indicators WHERE algorithm = ? AND value = ? LIMIT 1",
            arrayOf(algo, normalized)
        ).use { cursor ->
            if (!cursor.moveToFirst()) null else PublicHashIndicator(
                cursor.getString(0), cursor.getString(1), cursor.getString(2),
                cursor.getString(3), cursor.getString(4)
            )
        }
    }

    fun hashCount(context: Context): Int =
        db(context).rawQuery("SELECT COUNT(*) FROM hash_indicators", null).use {
            if (it.moveToFirst()) it.getInt(0) else 0
        }

    fun cveCount(context: Context): Int =
        db(context).rawQuery("SELECT COUNT(*) FROM cve_indicators", null).use {
            if (it.moveToFirst()) it.getInt(0) else 0
        }

    fun status(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("status", "Catalogue public non encore synchronisé.") ?: "Catalogue public non encore synchronisé."

    fun generatedAt(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("generated_at", "") ?: ""

    fun setStatus(context: Context, status: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("status", status.take(220))
            .apply()
    }

    internal fun validHash(algorithm: String, value: String): Boolean {
        val length = when (algorithm) {
            "md5" -> 32
            "sha1" -> 40
            "sha256" -> 64
            else -> return false
        }
        return value.matches(Regex("[a-f0-9]{${length}}"))
    }
}

object PublicIntelScheduler {
    private const val PERIODIC = "ikar_public_intel_daily"
    private const val IMMEDIATE = "ikar_public_intel_initial"

    fun enable(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = PeriodicWorkRequestBuilder<PublicIntelSyncWorker>(24, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request
        )
    }

    fun updateNow(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = OneTimeWorkRequestBuilder<PublicIntelSyncWorker>()
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            IMMEDIATE, ExistingWorkPolicy.KEEP, request
        )
    }
}

class PublicIntelSyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    companion object {
        private const val OWNER_REPO = "didierpolo77-crypto/IKAR-Cloudflare-Worker-"
        private const val REF = "feature/github-actions-intel-mirror"
        private const val RAW_BASE = "https://raw.githubusercontent.com/$OWNER_REPO/$REF/data/public-intel/"
        private const val MANIFEST_URL = RAW_BASE + "manifest.json"
        private const val RESERVED_FREE_BYTES = 48L * 1024L * 1024L
        private val EXPECTED_FILES = mapOf(
            "cisa_kev" to "cisa-kev.json",
            "aprensec" to "aprensec-hashes.json",
            "tweetfeed" to "tweetfeed-hashes.json"
        )
    }

    override suspend fun doWork(): Result {
        val staging = File(applicationContext.cacheDir, "public-intel-stage").apply { mkdirs() }
        return try {
            PublicIntelStore.setStatus(applicationContext, "Téléchargement du manifeste public…")
            val manifest = JSONObject(downloadSmallText(MANIFEST_URL))
            val generatedAt = manifest.optString("generated_at")
            val sources = manifest.optJSONObject("sources")
                ?: throw IllegalArgumentException("Manifeste sans liste de sources.")
            val hashesByKey = linkedMapOf<String, PublicHashIndicator>()
            val cvesById = linkedMapOf<String, PublicCveIndicator>()

            for ((sourceKey, expectedFile) in EXPECTED_FILES) {
                val source = sources.optJSONObject(sourceKey)
                    ?: throw IllegalArgumentException("Source absente du manifeste : $sourceKey")
                if (source.optString("status") != "success") {
                    throw java.io.IOException("Source $sourceKey indisponible ; catalogue précédent conservé.")
                }
                val fileName = source.optString("file")
                val expectedSha = source.optString("sha256").lowercase(Locale.ROOT)
                val expectedRecords = source.optInt("records", -1)
                if (fileName != expectedFile || !expectedSha.matches(Regex("[a-f0-9]{64}")) || expectedRecords < 1) {
                    throw IllegalArgumentException("Métadonnées invalides pour $sourceKey.")
                }

                val file = File(staging, fileName)
                downloadToFile(RAW_BASE + fileName, file)
                val actualSha = sha256WithoutFinalLf(file)
                if (actualSha != expectedSha) throw IllegalArgumentException("SHA-256 incorrect pour $fileName.")
                val snapshot = JSONObject(file.readText(Charsets.UTF_8))
                val records = snapshot.optJSONArray("records")
                    ?: throw IllegalArgumentException("Fichier sans tableau records : $fileName")
                if (records.length() != expectedRecords) {
                    throw IllegalArgumentException("Nombre d'enregistrements incohérent pour $fileName.")
                }

                when (sourceKey) {
                    "aprensec", "tweetfeed" -> {
                        for (i in 0 until records.length()) {
                            val record = records.optJSONObject(i) ?: continue
                            val algorithm = record.optString("algorithm").lowercase(Locale.ROOT)
                            val value = record.optString("value").lowercase(Locale.ROOT)
                            if (!PublicIntelStore.validHash(algorithm, value)) continue
                            val key = "$algorithm:$value"
                            val previous = hashesByKey[key]
                            val sourceName = if (sourceKey == "aprensec") "Aprensec Intelligence" else "TweetFeed"
                            val sourcesJoined = (previous?.sources.orEmpty().split("|").filter { it.isNotBlank() } + sourceName).distinct().joinToString("|")
                            val corroborated = sourceKey == "aprensec" || previous?.validationStatus == "source_corroborated"
                            hashesByKey[key] = PublicHashIndicator(
                                algorithm, value, sourcesJoined,
                                if (corroborated) "source_corroborated" else "pending",
                                record.optString("family").takeIf { it.isNotBlank() } ?: previous?.family
                            )
                        }
                    }
                    "cisa_kev" -> {
                        for (i in 0 until records.length()) {
                            val record = records.optJSONObject(i) ?: continue
                            val cve = record.optString("value").uppercase(Locale.ROOT)
                            if (!cve.matches(Regex("CVE-[0-9]{4}-[0-9]{4,19}"))) continue
                            cvesById[cve] = PublicCveIndicator(
                                cve,
                                record.optString("vendor"),
                                record.optString("product"),
                                record.optString("name"),
                                record.optString("date_added"),
                                record.optString("known_ransomware_use")
                            )
                        }
                    }
                }
            }

            if (hashesByKey.isEmpty() || cvesById.isEmpty()) {
                throw IllegalArgumentException("Catalogue incomplet : aucun hash ou aucune CVE valide.")
            }
            PublicIntelStore.replaceSnapshot(
                applicationContext,
                hashesByKey.values.toList(),
                cvesById.values.toList(),
                generatedAt
            )
            Result.success()
        } catch (error: java.io.IOException) {
            PublicIntelStore.setStatus(applicationContext, "Synchronisation différée : réseau ou espace disponible insuffisant.")
            Result.retry()
        } catch (error: Exception) {
            PublicIntelStore.setStatus(
                applicationContext,
                "Synchronisation refusée : ${error.message ?: error.javaClass.simpleName}"
            )
            Result.failure()
        } finally {
            staging.deleteRecursively()
        }
    }

    private fun downloadSmallText(endpoint: String): String {
        val file = File(applicationContext.cacheDir, "public-intel-manifest.tmp")
        downloadToFile(endpoint, file)
        return try { file.readText(Charsets.UTF_8) } finally { file.delete() }
    }

    private fun downloadToFile(endpoint: String, destination: File) {
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 20_000
            readTimeout = 60_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "IKAR-Assistant-Android-PublicIntel")
            setRequestProperty("Accept", "application/json")
        }
        try {
            val response = connection.responseCode
            if (response !in 200..299) throw java.io.IOException("HTTP $response")
            val parent = destination.parentFile ?: applicationContext.cacheDir
            if (StatFs(parent.absolutePath).availableBytes < RESERVED_FREE_BYTES) {
                throw java.io.IOException("Espace libre insuffisant.")
            }
            connection.inputStream.use { input ->
                FileOutputStream(destination).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (StatFs(parent.absolutePath).availableBytes < RESERVED_FREE_BYTES) {
                            throw java.io.IOException("Réserve d'espace libre atteinte.")
                        }
                        output.write(buffer, 0, count)
                    }
                    output.fd.sync()
                }
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun sha256WithoutFinalLf(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val length = file.length()
        var remaining = if (length > 0L) {
            file.inputStream().use { input ->
                var last = -1
                var count = 0L
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    digest.update(buffer, 0, read)
                    last = buffer[read - 1].toInt() and 0xff
                    count += read
                }
                if (last == 10) count - 1 else count
            }
        } else 0L
        // Re-hash the exact serialized JSON bytes; the publisher appends one LF after JSON.stringify().
        digest.reset()
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            var pending = -1
            while (true) {
                val value = input.read()
                if (value < 0) break
                if (pending >= 0) digest.update(pending.toByte())
                pending = value
            }
            if (pending >= 0 && pending != 10) digest.update(pending.toByte())
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
