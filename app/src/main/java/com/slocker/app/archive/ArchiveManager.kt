package com.slocker.app.archive

import com.slocker.app.crypto.VaultFormatException
import com.slocker.app.vault.VaultManager
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

data class ArchiveItem(
    val path: String,
    val size: Long,
    val isDirectory: Boolean
)

/** ZArchiver-style archive compression, inspection, extraction, and file ops. */
object ArchiveManager {

    fun isSupportedArchive(file: File): Boolean {
        val lower = file.name.lowercase()
        return lower.endsWith(".zip") || lower.endsWith(".tar") || lower.endsWith(".tar.gz") || lower.endsWith(".tgz")
    }

    fun compressToZip(sources: List<File>, destZip: File): File {
        ZipOutputStream(BufferedOutputStream(FileOutputStream(destZip), 65536)).use { zos ->
            for (src in sources) {
                addToZip(zos, src, src.name)
            }
        }
        return destZip
    }

    private fun addToZip(zos: ZipOutputStream, file: File, entryName: String) {
        if (file.isDirectory) {
            zos.putNextEntry(ZipEntry("$entryName/"))
            zos.closeArchiveOrEntrySafe()
            file.listFiles()?.sortedBy { it.name }?.forEach { child ->
                addToZip(zos, child, "$entryName/${child.name}")
            }
        } else {
            zos.putNextEntry(ZipEntry(entryName))
            BufferedInputStream(FileInputStream(file), 65536).use { it.copyTo(zos) }
            zos.closeEntry()
        }
    }

    private fun ZipOutputStream.closeArchiveOrEntrySafe() = closeEntry()

    fun listArchive(archive: File): List<ArchiveItem> {
        val lower = archive.name.lowercase()
        val items = mutableListOf<ArchiveItem>()
        if (lower.endsWith(".zip")) {
            ZipInputStream(BufferedInputStream(FileInputStream(archive))).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    items.add(ArchiveItem(entry.name, entry.size.coerceAtLeast(0L), entry.isDirectory))
                }
            }
            return items
        }

        val rawStream = BufferedInputStream(FileInputStream(archive))
        val tarStream = if (lower.endsWith(".gz") || lower.endsWith(".tgz")) {
            TarArchiveInputStream(GZIPInputStream(rawStream))
        } else {
            TarArchiveInputStream(rawStream)
        }
        tarStream.use { tis ->
            while (true) {
                val entry = tis.nextEntry ?: break
                items.add(ArchiveItem(entry.name, entry.size.coerceAtLeast(0L), entry.isDirectory))
            }
        }
        return items
    }

    fun extractArchive(archive: File, destDir: File): File {
        destDir.mkdirs()
        val canonicalRoot = destDir.canonicalFile
        val lower = archive.name.lowercase()

        if (lower.endsWith(".zip")) {
            ZipInputStream(BufferedInputStream(FileInputStream(archive))).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    val outFile = safeResolve(canonicalRoot, entry.name)
                    if (entry.isDirectory) {
                        outFile.mkdirs()
                    } else {
                        outFile.parentFile?.mkdirs()
                        BufferedOutputStream(FileOutputStream(outFile), 65536).use { out ->
                            zis.copyTo(out)
                        }
                    }
                }
            }
            return destDir
        }

        val rawStream = BufferedInputStream(FileInputStream(archive))
        val tis = if (lower.endsWith(".gz") || lower.endsWith(".tgz")) {
            TarArchiveInputStream(GZIPInputStream(rawStream))
        } else {
            TarArchiveInputStream(rawStream)
        }
        tis.use { stream ->
            while (true) {
                val entry = stream.nextEntry ?: break
                val outFile = safeResolve(canonicalRoot, entry.name)
                if (entry.isDirectory) {
                    outFile.mkdirs()
                } else {
                    outFile.parentFile?.mkdirs()
                    BufferedOutputStream(FileOutputStream(outFile), 65536).use { out ->
                        stream.copyTo(out)
                    }
                }
            }
        }
        return destDir
    }

    fun copyItem(src: File, destDir: File): File {
        val target = uniqueDestination(destDir, src.name)
        if (src.isDirectory) {
            target.mkdirs()
            src.listFiles()?.forEach { copyItem(it, target) }
        } else {
            src.copyTo(target, overwrite = false)
        }
        return target
    }

    fun moveItem(src: File, destDir: File): File {
        val target = uniqueDestination(destDir, src.name)
        if (src.renameTo(target)) return target
        copyItem(src, destDir)
        VaultManager.deleteRecursively(src)
        return target
    }

    private fun uniqueDestination(destDir: File, name: String): File {
        var candidate = File(destDir, name)
        if (!candidate.exists()) return candidate
        val base = name.substringBeforeLast('.', name)
        val ext = if ('.' in name) ".${name.substringAfterLast('.')}" else ""
        var i = 1
        while (candidate.exists()) {
            candidate = File(destDir, "$base ($i)$ext")
            i++
        }
        return candidate
    }

    private fun safeResolve(canonicalRoot: File, entryName: String): File {
        val clean = entryName.trimStart('/')
        if (clean.contains("..")) throw VaultFormatException("Unsafe archive entry: $entryName")
        val outFile = File(canonicalRoot, clean).canonicalFile
        if (outFile != canonicalRoot && !outFile.path.startsWith(canonicalRoot.path + File.separator)) {
            throw VaultFormatException("Zip-Slip traversal blocked: $entryName")
        }
        return outFile
    }
}
