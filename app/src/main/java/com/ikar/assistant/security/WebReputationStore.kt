package com.ikar.assistant.security

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.net.IDN
import java.util.Locale

/**
 * Independent, bounded local reputation catalogue for DNS names.
 *
 * File hashes (YARA/Public Intel) and CVEs are intentionally stored elsewhere.
 * Entries expire unless a source refresh succeeds; failed refreshes never erase
 * the last known-good snapshot.
 */
object WebReputationStore {
    data class SourceSummary(
        val source: String,
        val category: String,
        val count: Int,
        val updatedAt: Long,
        val digest: String,
        val status: String
    )

    private const val DB_NAME = "ikar_web_reputation.db"
    private const val PREFS = "ikar_web_reputation"
    private const val FILTER_FILE = "web-reputation-adblock.txt"
    private const val ACTIVE_WINDOW_MS = 14L * 24 * 60 * 60 * 1000
    @Volatile private var helper: ReputationDb? = null
    @Volatile private var domainCache: List<String>? = null
    @Volatile private var domainCacheExpiresAtMillis: Long = 0L

    private class ReputationDb(context: Context) :
        SQLiteOpenHelper(context.applicationContext, DB_NAME, null, 1) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
                """CREATE TABLE domain_indicators (
                    domain TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY(domain, source)
                )"""
            )
            db.execSQL("CREATE INDEX index_domain_indicators_expiry ON domain_indicators(expires_at)")
            db.execSQL("CREATE INDEX index_domain_indicators_domain ON domain_indicators(domain)")
            db.execSQL(
                """CREATE TABLE source_state (
                    source TEXT NOT NULL PRIMARY KEY,
                    category TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    digest TEXT NOT NULL,
                    status TEXT NOT NULL
                )"""
            )
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
    }

    private fun database(context: Context): SQLiteDatabase {
        val instance = helper ?: synchronized(this) {
            helper ?: ReputationDb(context.applicationContext).also { helper = it }
        }
        return instance.writableDatabase
    }

    fun normalizeDomain(raw: String): String? {
        val value = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (value.isBlank() || value.length > 253 ||
            value.contains("://") || value.contains('/') || value.contains(':') ||
            value.contains('@') || value.contains('*') || value.contains(' ')
        ) return null
        val ascii = runCatching { IDN.toASCII(value, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT) }
            .getOrNull() ?: return null
        if (ascii.length > 253 || !ascii.contains('.')) return null
        val labels = ascii.split('.')
        if (labels.size < 2 || labels.any { label ->
                label.isBlank() || label.length > 63 ||
                    !label.matches(Regex("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"))
            }) return null
        // Never treat localhost, single-label names, or documentation-only suffixes as public threats.
        if (ascii == "localhost" || ascii.endsWith(".localhost") ||
            ascii.endsWith(".example") || ascii.endsWith(".invalid") ||
            ascii.endsWith(".test") || ascii.endsWith(".local")
        ) return null
        return ascii
    }

    /**
     * Atomic replacement for one source only. The previous source snapshot is
     * retained if the newly downloaded/validated set is empty or invalid.
     */
    @Synchronized
    fun replaceSourceSnapshot(
        context: Context,
        source: String,
        category: String,
        rawDomains: Collection<String>,
        digest: String,
        nowMillis: Long = System.currentTimeMillis(),
        validityDays: Int = 14
    ): Int {
        require(source.isNotBlank() && category.isNotBlank())
        require(digest.matches(Regex("[a-fA-F0-9]{40,64}")))
        val domains = rawDomains.asSequence()
            .mapNotNull(::normalizeDomain)
            .distinct()
            .toList()
        require(domains.isNotEmpty()) { "La source $source n'a fourni aucun domaine valide." }

        val db = database(context)
        db.beginTransaction()
        try {
            db.delete("domain_indicators", "source = ?", arrayOf(source))
            val expiresAt = nowMillis + validityDays.coerceIn(1, 30) * 24L * 60 * 60 * 1000
            domains.forEach { domain ->
                val values = ContentValues().apply {
                    put("domain", domain)
                    put("source", source)
                    put("category", category)
                    put("confidence", "source-active")
                    put("updated_at", nowMillis)
                    put("expires_at", expiresAt)
                }
                db.insertOrThrow("domain_indicators", null, values)
            }
            val state = ContentValues().apply {
                put("source", source)
                put("category", category)
                put("count", domains.size)
                put("updated_at", nowMillis)
                put("digest", digest.lowercase(Locale.ROOT))
                put("status", "OK")
            }
            db.insertWithOnConflict("source_state", null, state, SQLiteDatabase.CONFLICT_REPLACE)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
        domainCache = null
        domainCacheExpiresAtMillis = 0L
        return domains.size
    }

    fun activeDomains(context: Context, nowMillis: Long = System.currentTimeMillis()): List<String> {
        domainCache?.let { cached ->
            if (nowMillis < domainCacheExpiresAtMillis) return cached
        }
        return synchronized(this) {
            domainCache?.let { cached ->
                if (nowMillis < domainCacheExpiresAtMillis) return@synchronized cached
            }
            val db = database(context)
            val values = mutableListOf<String>()
            db.rawQuery(
                "SELECT DISTINCT domain FROM domain_indicators WHERE expires_at > ? ORDER BY domain",
                arrayOf(nowMillis.toString())
            ).use { cursor ->
                while (cursor.moveToNext()) values += cursor.getString(0)
            }
            val nextExpiry = db.rawQuery(
                "SELECT MIN(expires_at) FROM domain_indicators WHERE expires_at > ?",
                arrayOf(nowMillis.toString())
            ).use { cursor ->
                if (cursor.moveToFirst()) cursor.getLong(0) else 0L
            }
            values.toList().also {
                domainCache = it
                domainCacheExpiresAtMillis = nextExpiry.takeIf { expiry -> expiry > nowMillis } ?: nowMillis
            }
        }
    }

    /** Stream the rule file from SQLite so the whole catalogue is never held as one giant string. */
    @Synchronized
    fun exportAdblockFilterFile(context: Context): File {
        val target = File(context.filesDir, FILTER_FILE)
        val staging = File(context.filesDir, "$FILTER_FILE.tmp")
        val seen = HashSet<String>()
        try {
            BufferedWriter(OutputStreamWriter(FileOutputStream(staging, false), Charsets.UTF_8), 64 * 1024).use { writer ->
                database(context).rawQuery(
                    "SELECT DISTINCT domain FROM domain_indicators WHERE expires_at > ? ORDER BY domain",
                    arrayOf(System.currentTimeMillis().toString())
                ).use { cursor ->
                    while (cursor.moveToNext()) {
                        val domain = cursor.getString(0)
                        if (seen.add(domain)) {
                            writer.write("||")
                            writer.write(domain)
                            writer.write("^")
                            writer.newLine()
                        }
                    }
                }
                // Manually blocked domains are combined with feed rules in the same DNS engine.
                ThreatIntelStore.customBlockedHosts(context).forEach { raw ->
                    val domain = normalizeDomain(raw) ?: return@forEach
                    if (seen.add(domain)) {
                        writer.write("||")
                        writer.write(domain)
                        writer.write("^")
                        writer.newLine()
                    }
                }
            }
            if (target.exists() && !target.delete()) error("Impossible de remplacer le filtre DNS.")
            check(staging.renameTo(target)) { "Impossible de publier le nouveau filtre DNS." }
            return target
        } catch (error: Throwable) {
            staging.delete()
            throw error
        }
    }

    fun sourceSummaries(context: Context): List<SourceSummary> {
        val summaries = mutableListOf<SourceSummary>()
        database(context).rawQuery(
            "SELECT source, category, count, updated_at, digest, status FROM source_state ORDER BY source",
            null
        ).use { cursor ->
            while (cursor.moveToNext()) {
                summaries += SourceSummary(
                    cursor.getString(0), cursor.getString(1), cursor.getInt(2),
                    cursor.getLong(3), cursor.getString(4), cursor.getString(5)
                )
            }
        }
        return summaries
    }

    fun status(context: Context): Map<String, Any> {
        val summaries = sourceSummaries(context)
        val now = System.currentTimeMillis()
        val count = activeDomains(context, now).size
        val lastUpdated = summaries.maxOfOrNull { it.updatedAt } ?: 0L
        val expired = summaries.any { now - it.updatedAt > ACTIVE_WINDOW_MS }
        return mapOf(
            "domainCount" to count,
            "sourceCount" to summaries.size,
            "lastUpdatedAt" to lastUpdated,
            "stale" to expired || (summaries.isNotEmpty() && count == 0),
            "sources" to summaries.map {
                mapOf(
                    "name" to it.source, "category" to it.category, "count" to it.count,
                    "updatedAt" to it.updatedAt, "digest" to it.digest, "status" to it.status
                )
            },
            "status" to when {
                summaries.isEmpty() -> "Base de réputation Web non synchronisée."
                count == 0 -> "Base de réputation Web expirée : mise à jour nécessaire."
                expired -> "Base de réputation Web partiellement ancienne."
                else -> "$count domaines actifs chargés depuis ${summaries.size} sources."
            },
            "updateStatus" to (context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString("update_status", "Aucune synchronisation effectuée.") ?: "Aucune synchronisation effectuée.")
        )
    }

    fun setUpdateStatus(context: Context, status: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("update_status", status.take(240))
            .putLong("last_attempt_at", System.currentTimeMillis())
            .apply()
    }
}
