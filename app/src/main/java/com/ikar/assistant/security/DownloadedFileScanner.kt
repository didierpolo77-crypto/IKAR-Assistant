package com.ikar.assistant.security

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import java.security.MessageDigest
import java.io.File

data class DownloadScanCandidate(
    val uri: Uri,
    val name: String,
    val sizeBytes: Long,
    val localReasons: List<String>
)

data class DownloadScanSummary(
    val scanned: Int,
    val flagged: List<String>,
    val unscanned: List<String>,
    val limitedEngineFiles: Int,
    val candidates: List<DownloadScanCandidate> = emptyList()
) {
    val hasAlerts: Boolean get() = flagged.isNotEmpty() || unscanned.isNotEmpty()
}

/**
 * Scans files saved by other apps inside a user-authorized shared folder (normally Downloads).
 * This is post-download detection: Android does not let an ordinary app intercept and veto
 * every other app's HTTPS download before it is written. No user file is deleted or moved.
 */
object DownloadedFileScanner {
    private const val PREFS = "ikar_download_scan_state"
    private const val SETTLE_DELAY_MS = 90_000L
    // Incomplete scans are retried periodically instead of being treated as final forever.
    private const val UNSCANNED_RETRY_DELAY_MS = 6L * 60L * 60L * 1000L
    private const val SCANNER_REVISION = "v6"

    /**
     * Keep verdict interpretation aligned with FileScanner's real verdict vocabulary.
     * In particular, a clean result explicitly says that it is not an absolute guarantee,
     * while an incomplete native-engine scan must be reported as unscanned, not infected.
     */
    internal fun isReportFlagged(verdict: String, indicators: List<String>): Boolean {
        if (indicators.isNotEmpty()) return true
        return verdict.startsWith("Fichier invalide") ||
            verdict.startsWith("Malware identifié") ||
            verdict.startsWith("Règle YARA") ||
            verdict.startsWith("Correspondance") ||
            verdict.startsWith("Vérification recommandée")
    }

    fun scanTree(context: Context, treeUri: Uri): DownloadScanSummary {
        val root = if (treeUri.scheme == "file") {
            DocumentFile.fromFile(File(treeUri.path ?: throw IllegalStateException("Chemin de stockage invalide.")))
        } else {
            DocumentFile.fromTreeUri(context, treeUri)
                ?: throw IllegalStateException("Le dossier sélectionné n'est plus accessible.")
        }
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val flagged = mutableListOf<String>()
        val unscanned = mutableListOf<String>()
        val candidates = mutableListOf<DownloadScanCandidate>()
        var scanned = 0
        var limited = 0
        val now = System.currentTimeMillis()

        // Breadth-first traversal avoids call-stack overflow and has no artificial
        // file-count or directory-depth cap. URI de-duplication protects against provider cycles.
        val pendingDirectories = java.util.ArrayDeque<DocumentFile>()
        val visitedDirectories = mutableSetOf<String>()
        pendingDirectories.add(root)
        while (pendingDirectories.isNotEmpty()) {
            val directory = pendingDirectories.removeFirst()
            val directoryKey = directory.uri.normalizeScheme().toString()
            if (!visitedDirectories.add(directoryKey)) continue

            val children = try {
                directory.listFiles()
            } catch (error: Exception) {
                unscanned += "Dossier inaccessible — ${directory.name ?: directory.uri.lastPathSegment ?: "sans nom"} : ${error.localizedMessage ?: error.javaClass.simpleName}. Son contenu n'a pas été vérifié."
                continue
            }
            children.forEach { item ->
                if (item.isDirectory) {
                    pendingDirectories.addLast(item)
                } else if (item.isFile && item.name?.startsWith(".") != true) {
                    val name = item.name ?: "fichier sans nom"
                    val modified = item.lastModified()
                    val size = item.length()
                    if (modified <= 0L || now - modified < SETTLE_DELAY_MS || size < 0L) {
                        return@forEach
                    }
                    val uriKey = sha256(item.uri.toString())
                    val signature = "$SCANNER_REVISION:$size:$modified"
                    val previous = prefs.getString(uriKey, null)
                    when {
                        previous == "CLEAN:$signature" -> return@forEach
                        previous == "FLAGGED:$signature" -> {
                            flagged += "$name — indicateur déjà détecté lors d'une analyse précédente ; fichier à examiner/isoler."
                            candidates += DownloadScanCandidate(
                                item.uri, name, size,
                                listOf("Indicateur local déjà relevé ; une vérification complémentaire est requise avant toute isolation.")
                            )
                            return@forEach
                        }
                        previous == "UNSCANNED:$signature" &&
                            now - prefs.getLong("attempt:$uriKey", 0L) < UNSCANNED_RETRY_DELAY_MS -> {
                            unscanned += "$name — analyse incomplète récemment ; nouvelle tentative planifiée. Fichier non vérifié."
                            return@forEach
                        }
                    }

                    // Record the attempt before reading so crashes and provider failures
                    // cannot make an incomplete file look clean or already processed.
                    prefs.edit().putLong("attempt:$uriKey", now).apply()
                    try {
                        val header = ByteArray(16)
                        context.contentResolver.openInputStream(item.uri)?.use { input ->
                            var offset = 0
                            while (offset < header.size) {
                                val count = input.read(header, offset, header.size - offset)
                                if (count <= 0) break
                                offset += count
                            }
                        } ?: throw IllegalStateException("Impossible de lire l'en-tête du fichier.")
                        val risk = DownloadRiskInspector.inspect(
                            name,
                            context.contentResolver.getType(item.uri),
                            header
                        )
                        val report = FileScanner.scan(context, item.uri, enrichOnline = false)
                        scanned++

                        var archiveFindings = emptyList<String>()
                        var archiveIncomplete: String? = null
                        val isZip = header.size >= 4 && header[0] == 0x50.toByte() &&
                            header[1] == 0x4b.toByte() && header[2] == 0x03.toByte() &&
                            header[3] == 0x04.toByte()
                        if (isZip) {
                            val archiveResult = context.contentResolver.openInputStream(item.uri)?.use { input ->
                                ArchiveContentInspector.inspect(input, size)
                            } ?: throw IllegalStateException("Impossible de relire l'archive.")
                            archiveFindings = archiveResult.findings
                            archiveIncomplete = archiveResult.incompleteReason
                        }

                        val highRisk = risk.highRisk
                        val caution = risk.caution
                        val reportFlagged = isReportFlagged(report.verdict, report.indicators)
                        if (reportFlagged) flagged += "$name — ${report.verdict}"
                        if (highRisk.isNotEmpty()) {
                            flagged += "$name — risque élevé : ${highRisk.joinToString("; ")}"
                        }
                        if (caution.isNotEmpty()) {
                            flagged += "$name — prudence : ${caution.joinToString("; ")}"
                        }
                        if (archiveFindings.isNotEmpty()) {
                            flagged += "$name — contenu d'archive à examiner : ${archiveFindings.joinToString("; ")}"
                        }

                        val localReasons = buildList {
                            addAll(report.indicators)
                            // Preserve the scanner's positive verdict even when an engine
                            // reports a detection without a separate indicator list. This
                            // keeps the file visible to the quarantine/review workflow.
                            if (reportFlagged && report.indicators.isEmpty()) add(report.verdict)
                            addAll(highRisk)
                            addAll(caution)
                            addAll(archiveFindings)
                        }.distinct()
                        if (localReasons.isNotEmpty()) {
                            candidates += DownloadScanCandidate(
                                uri = item.uri,
                                name = name,
                                sizeBytes = size,
                                localReasons = localReasons.take(8)
                            )
                        }

                        val partialReasons = mutableListOf<String>()
                        if (archiveIncomplete != null) {
                            partialReasons += "inspection d'archive incomplète : $archiveIncomplete"
                        }
                        if (report.engines.any { it.contains("Moteur Kotlin YARA-compatible") }) {
                            limited++
                            partialReasons += "libyara natif indisponible ; sous-ensemble YARA seulement"
                        }
                        if (report.engines.any {
                                it.contains("ClamAV natif non embarqué") ||
                                    it.contains("pont JNI et bases ClamAV à valider")
                            }
                        ) {
                            partialReasons += "ClamAV non opérationnel ; analyse multicouche incomplète"
                        }
                        if (partialReasons.isNotEmpty()) {
                            unscanned += "$name — ${partialReasons.joinToString("; ")}. Fichier non certifié sûr."
                            prefs.edit().putString(uriKey, "UNSCANNED:$signature").apply()
                        } else if (reportFlagged || highRisk.isNotEmpty() || caution.isNotEmpty()) {
                            prefs.edit().putString(uriKey, "FLAGGED:$signature").apply()
                        } else {
                            prefs.edit().putString(uriKey, "CLEAN:$signature").apply()
                        }
                    } catch (error: Exception) {
                        scanned++
                        prefs.edit().putString(uriKey, "UNSCANNED:$signature").apply()
                        unscanned += "$name — ${error.localizedMessage ?: error.javaClass.simpleName}. Fichier non vérifié."
                    }
                }
            }
        }

        // Every readable entry in the user-authorized tree is visited. Files that are
        // still being written are skipped and reconsidered on the next scheduled audit.
        prefs.edit().putLong("last_scan_at", now).apply()
        return DownloadScanSummary(
            scanned,
            flagged.distinct().take(20),
            unscanned.distinct().take(20),
            limited,
            candidates.distinctBy { it.uri.toString() }.take(10)
        )
    }

    private fun sha256(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
}
