package com.slocker.app.vault

import com.slocker.app.crypto.VaultCrypto
import com.slocker.app.crypto.VaultException
import com.slocker.app.crypto.VaultFormatException
import com.slocker.app.crypto.VaultHeader
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.UUID

data class TempVaultSession(
    val sessionId: String,
    val vaultFile: File,
    val unlockedTarget: File,
    val sessionRoot: File,
    val header: VaultHeader,
    val key: ByteArray,
    val initialFingerprint: String
)

object VaultManager {
    const val VAULT_EXTENSION = ".locked"

    fun inspectVault(vaultFile: File): VaultHeader {
        if (!vaultFile.isFile) throw VaultException("Vault file does not exist: ${vaultFile.name}")
        return FileInputStream(vaultFile).use { VaultCrypto.readHeader(it).first }
    }

    fun lockTarget(source: File, password: CharArray, cacheDir: File): File {
        if (!source.exists()) throw VaultException("Target does not exist: ${source.name}")
        if (source.name.endsWith(VAULT_EXTENSION)) throw VaultException("Already locked")
        val parent = source.parentFile ?: throw VaultException("Missing parent directory")
        val destVault = File(parent, "${source.name}$VAULT_EXTENSION")
        if (destVault.exists()) throw VaultException("Locked vault already exists: ${destVault.name}")

        val entryType = if (source.isDirectory) "dir" else "file"
        val header = VaultCrypto.createHeader(source.name, entryType)
        val key = VaultCrypto.deriveKey(password, header.salt, header.opslimit, header.memlimit)
        try {
            packSourceToVault(source, destVault, key, header, cacheDir)
        } finally {
            VaultCrypto.zeroBuffer(key)
        }
        deleteRecursively(source)
        return destVault
    }

    fun unlockTarget(vaultFile: File, password: CharArray, cacheDir: File): File {
        val headerPreview = inspectVault(vaultFile)
        val safeName = File(headerPreview.folderName).name
        if (safeName.isEmpty() || safeName == "." || safeName == "..") {
            throw VaultFormatException("Invalid item name in vault")
        }
        val parent = vaultFile.parentFile ?: throw VaultException("Missing parent directory")
        val dest = File(parent, safeName)
        if (dest.exists()) throw VaultException("Destination already exists: ${dest.name}")

        val staging = File(parent, ".unlock-${UUID.randomUUID()}")
        val key = VaultCrypto.deriveKey(password, headerPreview.salt, headerPreview.opslimit, headerPreview.memlimit)
        try {
            val header = decryptVaultToDir(vaultFile, key, staging, cacheDir)
            if (header.entryType == "file") {
                val extracted = File(staging, safeName)
                if (!extracted.isFile) throw VaultFormatException("Missing file payload in vault")
                if (!extracted.renameTo(dest)) {
                    extracted.copyTo(dest, overwrite = false)
                }
                deleteRecursively(staging)
            } else {
                if (!staging.renameTo(dest)) {
                    copyDirectory(staging, dest)
                    deleteRecursively(staging)
                }
            }
        } catch (e: Exception) {
            deleteRecursively(staging)
            throw e
        } finally {
            VaultCrypto.zeroBuffer(key)
        }
        vaultFile.delete()
        return dest
    }

    fun openTemporarySession(vaultFile: File, password: CharArray, cacheDir: File): TempVaultSession {
        val headerPreview = inspectVault(vaultFile)
        val safeName = File(headerPreview.folderName).name
        val sid = UUID.randomUUID().toString().replace("-", "")
        val sessionRoot = File(cacheDir, "sessions/$sid").apply { mkdirs() }
        val key = VaultCrypto.deriveKey(password, headerPreview.salt, headerPreview.opslimit, headerPreview.memlimit)

        return try {
            val extractDir = if (headerPreview.entryType == "file") sessionRoot else File(sessionRoot, safeName)
            val header = decryptVaultToDir(vaultFile, key, extractDir, cacheDir)
            val unlockedTarget = if (header.entryType == "file") File(sessionRoot, safeName) else extractDir
            val fp = computeTreeFingerprint(unlockedTarget)
            TempVaultSession(sid, vaultFile, unlockedTarget, sessionRoot, header, key, fp)
        } catch (e: Exception) {
            deleteRecursively(sessionRoot)
            VaultCrypto.zeroBuffer(key)
            throw e
        }
    }

    fun closeTemporarySession(session: TempVaultSession, cacheDir: File): Boolean {
        var modified = false
        try {
            if (session.unlockedTarget.exists()) {
                val currentFp = computeTreeFingerprint(session.unlockedTarget)
                if (currentFp != session.initialFingerprint) {
                    val newHeader = session.header.copy(noncePrefix = VaultCrypto.randomNoncePrefix())
                    packSourceToVault(session.unlockedTarget, session.vaultFile, session.key, newHeader, cacheDir)
                    modified = true
                }
            }
        } finally {
            deleteRecursively(session.sessionRoot)
            VaultCrypto.zeroBuffer(session.key)
        }
        return modified
    }

    private fun packSourceToVault(
        source: File,
        destVault: File,
        key: ByteArray,
        header: VaultHeader,
        cacheDir: File
    ) {
        val tarTmp = File.createTempFile("slocker_tar_", ".tmp", cacheDir)
        val encTmp = File(destVault.parentFile, ".${destVault.name}.${UUID.randomUUID()}.tmp")
        try {
            TarArchiveOutputStream(BufferedOutputStream(FileOutputStream(tarTmp))).use { tos ->
                tos.setLongFileMode(TarArchiveOutputStream.LONGFILE_POSIX)
                tos.setBigNumberMode(TarArchiveOutputStream.BIGNUMBER_POSIX)
                if (header.entryType == "file") {
                    addFileToTar(tos, source, source.name)
                } else {
                    addDirectoryContentsToTar(tos, source, "")
                }
            }
            FileInputStream(tarTmp).use { srcStream ->
                FileOutputStream(encTmp).use { dstStream ->
                    VaultCrypto.encryptStream(srcStream, dstStream, key, header)
                    dstStream.fd.sync()
                }
            }
            FileInputStream(encTmp).use { verifyIn ->
                VaultCrypto.verifyKeyOnVault(verifyIn, key)
            }
            if (destVault.exists()) destVault.delete()
            if (!encTmp.renameTo(destVault)) {
                encTmp.copyTo(destVault, overwrite = true)
                encTmp.delete()
            }
        } catch (e: Exception) {
            encTmp.delete()
            throw e
        } finally {
            tarTmp.delete()
        }
    }

    private fun addDirectoryContentsToTar(tos: TarArchiveOutputStream, dir: File, prefix: String) {
        val children = dir.listFiles()?.sortedBy { it.name } ?: return
        for (child in children) {
            val relName = if (prefix.isEmpty()) child.name else "$prefix/${child.name}"
            if (child.isDirectory) {
                val entry = TarArchiveEntry(child, "$relName/")
                tos.putArchiveEntry(entry)
                tos.closeArchiveEntry()
                addDirectoryContentsToTar(tos, child, relName)
            } else {
                addFileToTar(tos, child, relName)
            }
        }
    }

    private fun addFileToTar(tos: TarArchiveOutputStream, file: File, relName: String) {
        val entry = TarArchiveEntry(file, relName)
        tos.putArchiveEntry(entry)
        BufferedInputStream(FileInputStream(file), 65536).use { it.copyTo(tos) }
        tos.closeArchiveEntry()
    }

    private fun decryptVaultToDir(
        vaultFile: File,
        key: ByteArray,
        targetDir: File,
        cacheDir: File
    ): VaultHeader {
        targetDir.mkdirs()
        val tarTmp = File.createTempFile("slocker_dec_", ".tmp", cacheDir)
        return try {
            val header = FileInputStream(vaultFile).use { srcIn ->
                FileOutputStream(tarTmp).use { tarOut ->
                    VaultCrypto.decryptStream(srcIn, tarOut, key)
                }
            }
            val canonicalRoot = targetDir.canonicalFile
            TarArchiveInputStream(BufferedInputStream(FileInputStream(tarTmp))).use { tis ->
                while (true) {
                    val entry = tis.nextEntry ?: break
                    val clean = entry.name.trimStart('/')
                    if (clean.contains("..") || entry.isSymbolicLink || entry.isLink) {
                        if (clean.contains("..")) throw VaultFormatException("Unsafe archive entry: ${entry.name}")
                        continue
                    }
                    val outFile = File(canonicalRoot, clean).canonicalFile
                    if (outFile != canonicalRoot && !outFile.path.startsWith(canonicalRoot.path + File.separator)) {
                        throw VaultFormatException("Archive traversal blocked: ${entry.name}")
                    }
                    if (entry.isDirectory) {
                        outFile.mkdirs()
                    } else {
                        outFile.parentFile?.mkdirs()
                        BufferedOutputStream(FileOutputStream(outFile), 65536).use { out ->
                            tis.copyTo(out)
                        }
                    }
                }
            }
            header
        } finally {
            tarTmp.delete()
        }
    }

    fun computeTreeFingerprint(root: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        fun walk(f: File, rel: String) {
            if (f.isDirectory) {
                md.update("D:$rel\u0000".toByteArray())
                f.listFiles()?.sortedBy { it.name }?.forEach { child ->
                    walk(child, if (rel.isEmpty()) child.name else "$rel/${child.name}")
                }
            } else if (f.isFile) {
                md.update("F:$rel:${f.length()}:${f.lastModified()}\u0000".toByteArray())
            }
        }
        walk(root, root.name)
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    private fun copyDirectory(src: File, dst: File) {
        dst.mkdirs()
        src.listFiles()?.forEach { child ->
            val target = File(dst, child.name)
            if (child.isDirectory) copyDirectory(child, target) else child.copyTo(target, overwrite = true)
        }
    }

    fun deleteRecursively(file: File) {
        if (!file.exists()) return
        if (file.isDirectory) {
            file.listFiles()?.forEach { deleteRecursively(it) }
        }
        file.delete()
    }
}
