package com.ikar.assistant.security

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File
import java.security.MessageDigest

data class FileScanReport(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val isApk: Boolean,
    val packageName: String?,
    val requestedSensitivePermissions: List<String>,
    val apkVersionName: String? = null,
    val apkVersionCode: Long? = null,
    val targetSdk: Int? = null,
    val certificateSha256: String? = null,
    val indicators: List<String>,
    val verdict: String,
    val updateAssessment: String? = null,
    val malwareBazaar: MalwareBazaarReport? = null,
    val engines: List<String> = emptyList(),
    val apkComponentFindings: List<String> = emptyList()
)

/**
 * Conservative verdict policy: absence of matches is not a clean bill of health
 * when the complete native YARA engine is unavailable.
 */
internal object AntivirusVerdictPolicy {
    fun evaluate(
        malformed: Boolean,
        exactHashMatch: Boolean,
        yaraMatchCount: Int,
        urlhausMatch: Boolean,
        otherIndicators: Boolean,
        officialYaraAvailable: Boolean
    ): String = when {
        malformed -> "Fichier invalide ou non vérifiable"
        exactHashMatch -> "Malware identifié par empreinte SHA-256 — confirmation exacte"
        yaraMatchCount > 0 -> "Règle YARA locale déclenchée — vérification recommandée"
        urlhausMatch -> "Correspondance avec un indicateur URLhaus — vérification recommandée"
        otherIndicators -> "Vérification recommandée"
        !officialYaraAvailable ->
            "Analyse partielle — aucun indicateur trouvé par les moteurs disponibles; libyara complet indisponible"
        else ->
            "Aucun indicateur détecté par les moteurs exécutés — cela ne garantit pas l'absence de malware"
    }
}

/**
 * Offline, read-only first-pass scanner for a file explicitly selected by the user.
 * A hash is an identifier, not a malware verdict. Heuristics are indicators only.
 */
object FileScanner {
    // Protect the 32-bit device and cache storage from unexpectedly huge documents.
    // This is a scan-size safety bound, not a malware-database row limit.
    private const val MAX_SCAN_BYTES = 512L * 1024L * 1024L

    private val sensitivePermissions = mapOf(
        "android.permission.RECORD_AUDIO" to "Microphone",
        "android.permission.CAMERA" to "Caméra",
        "android.permission.ACCESS_FINE_LOCATION" to "Localisation précise",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Localisation en arrière-plan",
        "android.permission.READ_SMS" to "Lecture des SMS",
        "android.permission.RECEIVE_SMS" to "Réception des SMS",
        "android.permission.SEND_SMS" to "Envoi de SMS",
        "android.permission.READ_CALL_LOG" to "Journal d'appels",
        "android.permission.READ_CONTACTS" to "Contacts",
        "android.permission.READ_PHONE_STATE" to "État du téléphone"
    )

    fun scan(context: Context, uri: Uri, enrichOnline: Boolean = true): FileScanReport {
        val resolver = context.contentResolver
        val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            } ?: "fichier sélectionné"

        val declaredSize = resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)
            ?.use { cursor -> if (cursor.moveToFirst()) cursor.getLong(0).takeIf { it >= 0 } else null }
        if (declaredSize != null && declaredSize > MAX_SCAN_BYTES) {
            throw IllegalArgumentException("Fichier trop volumineux pour une analyse sûre sur cet appareil (limite 512 Mo).")
        }
        val usableBytes = context.cacheDir.usableSpace
        if (declaredSize != null && usableBytes < declaredSize + 8L * 1024L * 1024L) {
            throw IllegalStateException("Espace temporaire insuffisant pour analyser ce fichier en sécurité.")
        }
        val temp = File.createTempFile("ikar_scan_", ".bin", context.cacheDir)
        try {
            var total = 0L
            val digest = MessageDigest.getInstance("SHA-256")
            val sha1Digest = MessageDigest.getInstance("SHA-1")
            val md5Digest = MessageDigest.getInstance("MD5")
            resolver.openInputStream(uri)?.use { input ->
                temp.outputStream().buffered().use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        total += count
                        if (total > MAX_SCAN_BYTES) {
                            throw IllegalArgumentException("Fichier trop volumineux pour une analyse sûre sur cet appareil (limite 512 Mo).")
                        }
                        if (context.cacheDir.usableSpace < 8L * 1024L * 1024L) {
                            throw IllegalStateException("Espace temporaire insuffisant : analyse interrompue pour protéger le stockage.")
                        }
                        digest.update(buffer, 0, count)
                        sha1Digest.update(buffer, 0, count)
                        md5Digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                }
            } ?: throw IllegalStateException("Impossible de lire ce fichier.")

            val hash = digest.digest().joinToString("") { "%02x".format(it) }
            val indicators = mutableListOf<String>()
            val sha1Hash = sha1Digest.digest().joinToString("") { "%02x".format(it) }
            val md5Hash = md5Digest.digest().joinToString("") { "%02x".format(it) }
            for ((algorithm, value) in listOf("sha256" to hash, "sha1" to sha1Hash, "md5" to md5Hash)) {
                val match = PublicIntelStore.containsHash(context, algorithm, value) ?: continue
                indicators += "Correspondance catalogue public hors ligne (${match.sources}, ${match.algorithm.uppercase()}): indicateur à examiner, pas preuve suffisante d’infection."
            }
            val knownPayloadIndicator = ThreatIntelStore.isKnownSha256(context, hash)
            if (knownPayloadIndicator) {
                indicators += "Empreinte SHA-256 présente dans le flux URLhaus de payloads collectés : indicateur à examiner, pas preuve suffisante d'infection."
            }
            val threatFoxHashIndicator = ThreatFoxStore.isKnownSha256(context, hash, minConfidence = 70)
            if (threatFoxHashIndicator) {
                indicators += "Empreinte SHA-256 présente dans ThreatFox avec confiance d'au moins 70/100 : correspondance à examiner, pas preuve suffisante d'infection."
            }
            val apkByName = name.endsWith(".apk", ignoreCase = true)
            val header = ByteArray(4)
            temp.inputStream().use { it.read(header) }
            val isZip = header.size == 4 && header[0] == 0x50.toByte() &&
                header[1] == 0x4b.toByte() && header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
            val isApk = apkByName && isZip

            if (apkByName && !isZip) indicators += "Extension APK mais signature ZIP absente : fichier à vérifier."
            if (total == 0L) indicators += "Fichier vide."

            // No artificial file-size cutoff: libyara scans the file path directly.
            // If native libyara is unavailable, the local fallback also streams fixed-size
            // chunks instead of loading the whole file into the 32-bit process memory.
            val nativeYara = NativeYaraEngine.scan(context, temp)
            val usingOfficialYara = nativeYara.available
            val yaraMatches = if (usingOfficialYara) {
                nativeYara.matches.map {
                    LocalYaraRuleEngine.Match(it, "déclenchée par libyara 4.5.0 natif.")
                }
            } else {
                LocalYaraRuleEngine.scan(context, temp)
            }
            yaraMatches.forEach { match ->
                indicators += "Règle YARA locale ${match.rule} : ${match.detail}"
            }
            // Enrich local YARA/hash results with MalwareBazaar metadata. Only hashes and rule names leave the device.
            val malwareBazaar = MalwareBazaarClient.enrich(
                context, hash, yaraMatches.map { it.rule }, allowNetwork = enrichOnline
            )
            if (malwareBazaar?.exactHashMatch == true) {
                indicators += "Empreinte SHA-256 confirmée dans MalwareBazaar${malwareBazaar.family?.let { " : famille $it" } ?: ""}."
            } else if (malwareBazaar?.relatedRuleFamilies?.isNotEmpty() == true) {
                indicators += "Familles associées aux règles YARA (références MalwareBazaar, pas identification exacte) : ${malwareBazaar.relatedRuleFamilies.values.flatten().distinct().joinToString(", ")}."
            }
            val clamAvStatus = ClamAvEngineStatus.inspect(context)

            var packageName: String? = null
            var apkVersionName: String? = null
            var apkVersionCode: Long? = null
            var targetSdk: Int? = null
            var certificateSha256: String? = null
            var apkComponentFindings: List<String> = emptyList()
            val sensitive = mutableListOf<String>()
            if (isApk) {
                @Suppress("DEPRECATION")
                val info = context.packageManager.getPackageArchiveInfo(
                    temp.absolutePath,
                    PackageManager.GET_PERMISSIONS or PackageManager.GET_META_DATA or
                        PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
                        PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or
                        (if (android.os.Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)
                )
                if (info == null) {
                    indicators += "Android n'a pas pu lire le manifeste de cet APK."
                } else {
                    packageName = info.packageName
                    apkComponentFindings = ApkComponentRiskAnalyzer.assess(
                        buildList {
                            info.activities.orEmpty().forEach {
                                add(ApkComponentRiskAnalyzer.Component(it.name, "activité", it.exported, it.permission))
                            }
                            info.services.orEmpty().forEach {
                                add(ApkComponentRiskAnalyzer.Component(it.name, "service", it.exported, it.permission))
                            }
                            info.receivers.orEmpty().forEach {
                                add(ApkComponentRiskAnalyzer.Component(it.name, "récepteur", it.exported, it.permission))
                            }
                            info.providers.orEmpty().forEach { provider ->
                                val permission = listOfNotNull(
                                    provider.readPermission, provider.writePermission
                                ).filter { it.isNotBlank() }.distinct().joinToString(", ").ifBlank { null }
                                add(ApkComponentRiskAnalyzer.Component(provider.name, "fournisseur", provider.exported, permission))
                            }
                        }
                    )
                    apkComponentFindings.forEach { indicators += it }
                    apkVersionName = info.versionName
                    apkVersionCode = if (android.os.Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
                    targetSdk = info.applicationInfo?.targetSdkVersion
                    val apkSignatures = if (android.os.Build.VERSION.SDK_INT >= 28) {
                        info.signingInfo?.apkContentsSigners?.toList().orEmpty()
                    } else {
                        @Suppress("DEPRECATION")
                        info.signatures?.toList().orEmpty()
                    }
                    certificateSha256 = apkSignatures.firstOrNull()?.let { signature ->
                        MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                            .joinToString("") { "%02x".format(it) }
                    }
                    if (certificateSha256 == null) {
                        indicators += "Certificat de signature APK absent ou illisible."
                    }
                    info.requestedPermissions.orEmpty().forEach { permission ->
                        sensitivePermissions[permission]?.let { sensitive += it }
                    }
                    if (sensitive.isNotEmpty()) {
                        indicators += "Permissions sensibles déclarées : ${sensitive.distinct().joinToString(", ")}."
                    }
                    val flags = info.applicationInfo?.flags ?: 0
                    if ((flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                        indicators += "APK marqué comme déboguable."
                    }
                    if ((flags and android.content.pm.ApplicationInfo.FLAG_TEST_ONLY) != 0) {
                        indicators += "APK marqué comme réservé aux tests."
                    }
                }
            } else if (apkByName) {
                indicators += "Le fichier n'a pas été reconnu comme une archive APK valide."
            }

            val malformed = indicators.any {
                it.contains("signature ZIP absente") ||
                    it.contains("n'a pas pu lire") ||
                    it.contains("pas été reconnu")
            }
            val verdict = AntivirusVerdictPolicy.evaluate(
                malformed = malformed,
                exactHashMatch = malwareBazaar?.exactHashMatch == true,
                yaraMatchCount = yaraMatches.size,
                urlhausMatch = knownPayloadIndicator,
                otherIndicators = indicators.isNotEmpty(),
                officialYaraAvailable = usingOfficialYara
            )
            val engines = buildList {
                add("SHA-256")
                add("Catalogue public Aprensec/TweetFeed (${PublicIntelStore.hashCount(context)} empreintes locales; ${PublicIntelStore.cveCount(context)} CVE; ${PublicIntelStore.status(context)})")
                add(when {
                    usingOfficialYara -> "libyara 4.5.0 officiel ARMv7 exécuté (${yaraMatches.size} règle(s) déclenchée(s))"
                    else -> "Moteur Kotlin YARA-compatible (sous-ensemble, lecture en flux) exécuté (${yaraMatches.size} règle(s)); seules les règles intégrées sont analysées : YARA Forge nécessite libyara natif. Libyara indisponible : ${nativeYara.error ?: "raison inconnue"}"
                })
                add("URLhaus SHA-256 (${if (ThreatIntelStore.hashCount(context) > 0) "base présente" else "base absente"})")
                add("ThreatFox IOC (${ThreatFoxStore.activeCount(context)} indicateurs non expirés)")
                add("ClamAV : ${clamAvStatus.detail}")
                add("Base YARA Forge : ${YaraForgeRulesStatus.status(context)}")
            }
            AntivirusScanHistory.record(context, name, hash, verdict, engines)
            val updateAssessment = if (isApk && packageName != null) {
                assessUpdateCompatibility(context, temp.absolutePath, packageName)
            } else null

            return FileScanReport(
                fileName = name,
                sizeBytes = total,
                sha256 = hash,
                isApk = isApk,
                packageName = packageName,
                requestedSensitivePermissions = sensitive.distinct(),
                apkVersionName = if (isApk) apkVersionName else null,
                apkVersionCode = if (isApk) apkVersionCode else null,
                targetSdk = if (isApk) targetSdk else null,
                certificateSha256 = if (isApk) certificateSha256 else null,
                indicators = indicators,
                verdict = verdict,
                updateAssessment = updateAssessment,
                malwareBazaar = malwareBazaar,
                engines = engines,
                apkComponentFindings = apkComponentFindings
            )
        } finally {
            temp.delete()
        }
    }
    private fun assessUpdateCompatibility(context: Context, apkPath: String, candidatePackage: String): String {
        if (candidatePackage != context.packageName) {
            return "Cet APK n'est pas une mise à jour de cette installation IKAR (identifiant de paquet différent)."
        }
        return try {
            val pm = context.packageManager
            val flags = if (android.os.Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
            @Suppress("DEPRECATION")
            val candidate = pm.getPackageArchiveInfo(apkPath, flags)
                ?: return "Impossible de lire le certificat de signature de cet APK."
            @Suppress("DEPRECATION")
            val installed = pm.getPackageInfo(context.packageName, flags)

            fun digests(info: android.content.pm.PackageInfo): Set<String> {
                val signatures = if (android.os.Build.VERSION.SDK_INT >= 28) {
                    info.signingInfo?.apkContentsSigners?.toList().orEmpty()
                } else {
                    @Suppress("DEPRECATION")
                    info.signatures?.toList().orEmpty()
                }
                return signatures.map { signature ->
                    MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                        .joinToString("") { "%02x".format(it) }
                }.toSet()
            }

            if (digests(candidate).isEmpty() || digests(installed).isEmpty()) {
                "Signature absente ou illisible : n'installe pas cet APK comme mise à jour."
            } else if (digests(candidate) != digests(installed)) {
                "ATTENTION : certificat différent de celui de l'application installée. Android devrait refuser la mise à jour."
            } else {
                val candidateVersion = if (android.os.Build.VERSION.SDK_INT >= 28) candidate.longVersionCode else candidate.versionCode.toLong()
                val installedVersion = if (android.os.Build.VERSION.SDK_INT >= 28) installed.longVersionCode else installed.versionCode.toLong()
                if (candidateVersion > installedVersion) {
                    "Signature identique et version plus récente : candidat compatible sur le plan de la signature. Android doit encore confirmer l'installation."
                } else {
                    "Signature identique, mais la version APK n'est pas plus récente que celle installée."
                }
            }
        } catch (error: Exception) {
            "Vérification de signature impossible : " + error.javaClass.simpleName + "."
        }
    }

}
