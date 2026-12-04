package com.ikar.assistant.security

import android.content.Context
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.documentfile.provider.DocumentFile
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypted, app-private recovery copy for files the user explicitly selects.
 *
 * This protects the recovery copy from ordinary writes by other apps through
 * Android's application sandbox. It does NOT intercept or deny writes to the
 * original shared-storage document and is not automatic ransomware rollback.
 */
object RansomwareRecoveryVault {
    private const val KEY_ALIAS = "ikar_ransomware_recovery_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128
    private const val IV_BYTES = 12
    private const val MAX_BACKUP_BYTES = 100L * 1024L * 1024L
    private const val MAX_VAULT_BYTES = 512L * 1024L * 1024L
    private const val HEADER = "IKV1"

    data class Backup(
        val id: String,
        val originalName: String,
        val sizeBytes: Long,
        val storedAt: Long,
        val sha256: String
    )

    private fun vaultDir(context: Context): File =
        File(context.noBackupFilesDir, "ransomware-recovery").apply {
            if (!exists() && !mkdirs()) throw IllegalStateException("Impossible de créer le coffre IKAR.")
        }

    private fun storedBytes(context: Context): Long =
        vaultDir(context).listFiles()?.filter { it.isFile && it.extension == "ikv" }
            ?.sumOf { it.length() } ?: 0L

    /** InputStream.read(byteArray) may return fewer bytes than requested. */
    private fun readFully(input: InputStream, buffer: ByteArray): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val count = input.read(buffer, offset, buffer.size - offset)
            if (count < 0) return false
            if (count == 0) {
                val single = input.read()
                if (single < 0) return false
                buffer[offset++] = single.toByte()
            } else {
                offset += count
            }
        }
        return true
    }

    private fun key(): javax.crypto.SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? javax.crypto.SecretKey)?.let { return it }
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

    private fun safeName(value: String): String =
        value.replace('/', '_')
            .replace('\\\\', '_')
            .replace(Regex("[\\\\p{Cntrl}]"), "_")
            .take(180)
            .ifBlank { "ikar-restored-file.bin" }

    private fun metadataFile(context: Context, id: String) =
        File(vaultDir(context), "$id.meta")

    private fun readMetadata(context: Context, id: String): Backup {
        require(isValidId(id)) { "Identifiant de sauvegarde invalide." }
        val file = metadataFile(context, id)
        require(file.isFile) { "Métadonnées de quarantaine absentes." }
        val json = JSONObject(file.readText(Charsets.UTF_8))
        val name = safeName(json.optString("name", "fichier"))
        val size = json.optLong("size", -1L)
        val storedAt = json.optLong("storedAt", 0L)
        val hash = json.optString("sha256").lowercase()
        require(size >= 0L && storedAt > 0L && hash.matches(Regex("[a-f0-9]{64}"))) {
            "Métadonnées de quarantaine invalides."
        }
        return Backup(id, name, size, storedAt, hash)
    }

    private fun isValidId(id: String): Boolean =
        id.matches(Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}"))

    /** Makes an encrypted recovery copy of a user-authorized SAF document. */
    @Synchronized
    fun backup(context: Context, documentUri: Uri): Backup {
        val resolver = context.contentResolver
        val document = DocumentFile.fromSingleUri(context, documentUri)
            ?: throw IllegalArgumentException("Document non accessible.")
        val name = safeName(document.name?.ifBlank { "document" } ?: "document")
        val id = java.util.UUID.randomUUID().toString()
        val directory = vaultDir(context)
        val destination = File(directory, "$id.ikv")
        val temporary = File(directory, "$id.tmp")
        val metadata = metadataFile(context, id)
        val metadataTemporary = File(directory, "$id.meta.tmp")
        val existingBytes = storedBytes(context)
        require(existingBytes < MAX_VAULT_BYTES) {
            "Coffre plein (512 Mo). Supprime des anciennes sauvegardes avant d'en ajouter."
        }
        require(directory.usableSpace >= 16L * 1024L * 1024L) {
            "Espace libre insuffisant pour créer une sauvegarde protégée."
        }

        var total = 0L
        val digest = MessageDigest.getInstance("SHA-256")
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key())
            val iv = cipher.iv
            require(iv.size == IV_BYTES) { "Paramètres de chiffrement inattendus." }

            resolver.openInputStream(documentUri)?.use { input ->
                temporary.outputStream().buffered().use { raw ->
                    raw.write(HEADER.toByteArray(Charsets.US_ASCII))
                    raw.write(iv)
                    CipherOutputStream(raw, cipher).use { encrypted ->
                        val buffer = ByteArray(32 * 1024)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            total += count
                            require(total <= MAX_BACKUP_BYTES) { "Limite par fichier : 100 Mo." }
                            require(existingBytes + total <= MAX_VAULT_BYTES) {
                                "Coffre plein (512 Mo). Supprime des anciennes sauvegardes avant d'en ajouter."
                            }
                            require(directory.usableSpace >= 8L * 1024L * 1024L) {
                                "Espace libre insuffisant : sauvegarde interrompue."
                            }
                            digest.update(buffer, 0, count)
                            encrypted.write(buffer, 0, count)
                        }
                    }
                }
            } ?: throw IllegalStateException("Impossible de lire le document.")

            val hash = digest.digest().toHex()
            val storedAt = System.currentTimeMillis()
            val record = Backup(id, name, total, storedAt, hash)
            JSONObject()
                .put("format", 1)
                .put("name", name)
                .put("size", total)
                .put("storedAt", storedAt)
                .put("sha256", hash)
                .writeTo(metadataTemporary)

            if (!temporary.renameTo(destination)) {
                throw IllegalStateException("Impossible de finaliser la copie chiffrée.")
            }
            if (!metadataTemporary.renameTo(metadata)) {
                destination.delete()
                throw IllegalStateException("Impossible d'enregistrer les métadonnées d'intégrité.")
            }
            return record
        } catch (error: Exception) {
            temporary.delete()
            metadataTemporary.delete()
            if (!metadata.isFile) destination.delete()
            throw error
        }
    }

    /** Decrypts and verifies a recovery copy to a NEW SAF document; never overwrites the source. */
    @Synchronized
    fun restoreToNewDocument(context: Context, backupId: String, destinationFolder: Uri): Uri {
        val record = readMetadata(context, backupId)
        val encryptedFile = File(vaultDir(context), "$backupId.ikv")
        require(encryptedFile.isFile) { "Copie de récupération introuvable." }
        val folder = DocumentFile.fromTreeUri(context, destinationFolder)
            ?: throw IllegalArgumentException("Dossier de destination inaccessible.")
        require(folder.isDirectory && folder.canWrite()) { "Dossier non accessible en écriture." }

        encryptedFile.inputStream().buffered().use { input ->
            val header = ByteArray(4)
            require(readFully(input, header) && header.contentEquals(HEADER.toByteArray(Charsets.US_ASCII))) {
                "Format de sauvegarde invalide."
            }
            val iv = ByteArray(IV_BYTES)
            require(readFully(input, iv)) { "En-tête de sauvegarde incomplet." }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, iv))

            val outputDoc = folder.createFile("application/octet-stream", safeName(record.originalName))
                ?: throw IllegalStateException("Impossible de créer le nouveau fichier restauré.")
            try {
                val digest = MessageDigest.getInstance("SHA-256")
                var restoredBytes = 0L
                context.contentResolver.openOutputStream(outputDoc.uri, "w")?.use { output ->
                    CipherInputStream(input, cipher).use { decrypted ->
                        val buffer = ByteArray(32 * 1024)
                        while (true) {
                            val count = decrypted.read(buffer)
                            if (count < 0) break
                            restoredBytes += count
                            require(restoredBytes <= MAX_BACKUP_BYTES) {
                                "Copie restaurée supérieure à la limite autorisée."
                            }
                            digest.update(buffer, 0, count)
                            output.write(buffer, 0, count)
                        }
                        output.flush()
                    }
                } ?: throw IllegalStateException("Impossible d'écrire le fichier restauré.")

                val actualHash = digest.digest().toHex()
                require(restoredBytes == record.sizeBytes && actualHash == record.sha256) {
                    "Contrôle d'intégrité échoué : fichier restauré supprimé."
                }
            } catch (error: Exception) {
                outputDoc.delete()
                throw error
            }
            return outputDoc.uri
        }
    }

    /** Returns only complete records whose encrypted payload still exists. */
    @Synchronized
    fun listBackups(context: Context): List<Backup> =
        vaultDir(context).listFiles()
            ?.filter { it.isFile && it.extension == "ikv" }
            ?.mapNotNull { file -> runCatching { readMetadata(context, file.nameWithoutExtension) }.getOrNull() }
            ?.sortedByDescending { it.storedAt }
            .orEmpty()

    /** Removes one recovery copy only after an explicit caller action. */
    @Synchronized
    fun delete(context: Context, backupId: String): Boolean {
        require(isValidId(backupId)) { "Identifiant de sauvegarde invalide." }
        val encrypted = File(vaultDir(context), "$backupId.ikv")
        val metadata = metadataFile(context, backupId)
        if (!encrypted.exists() && !metadata.exists()) return false
        val encryptedDeleted = !encrypted.exists() || encrypted.delete()
        val metadataDeleted = !metadata.exists() || metadata.delete()
        return encryptedDeleted && metadataDeleted
    }

    /** Compatibility accessor retained for existing callers. */
    fun list(context: Context): List<String> = listBackups(context).map { it.id }

    private fun JSONObject.writeTo(file: File) {
        file.writeText(toString(), Charsets.UTF_8)
    }

    private fun ByteArray.toHex(): String =
        joinToString("") { "%02x".format(it) }
}
