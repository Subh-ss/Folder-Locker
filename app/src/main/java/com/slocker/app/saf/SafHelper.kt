package com.slocker.app.saf

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import androidx.documentfile.provider.DocumentFile
import com.slocker.app.vault.VaultManager
import java.io.File
import java.io.FileOutputStream

/** Storage Access Framework helper for USB OTG, SD cards, and permitted app subfolders. */
object SafHelper {

    fun buildOpenTreeIntent(): Intent {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
            addFlags(
                Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                    Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
                    Intent.FLAG_GRANT_PREFIX_URI_PERMISSION
            )
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val initialUri = DocumentsContract.buildDocumentUri(
                "com.android.externalstorage.documents",
                "primary:"
            )
            intent.putExtra(DocumentsContract.EXTRA_INITIAL_URI, initialUri)
        }
        return intent
    }

    fun persistPermission(context: Context, treeUri: Uri) {
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        context.contentResolver.takePersistableUriPermission(treeUri, flags)
    }

    /** Stage a SAF folder/file into cache so S-Locker can lock/unlock/extract, then sync back. */
    fun importSafDocumentToStaging(context: Context, doc: DocumentFile, destParent: File): File {
        val name = doc.name ?: "item"
        val out = File(destParent, name)
        if (doc.isDirectory) {
            out.mkdirs()
            doc.listFiles().forEach { child ->
                importSafDocumentToStaging(context, child, out)
            }
        } else {
            context.contentResolver.openInputStream(doc.uri)?.use { input ->
                FileOutputStream(out).use { output -> input.copyTo(output) }
            }
        }
        return out
    }

    fun exportFileToSafTree(context: Context, src: File, targetTree: DocumentFile, mimeType: String = "application/octet-stream"): DocumentFile? {
        if (src.isDirectory) {
            val sub = targetTree.createDirectory(src.name) ?: return null
            src.listFiles()?.forEach { child ->
                exportFileToSafTree(context, child, sub)
            }
            return sub
        }
        targetTree.findFile(src.name)?.delete()
        val created = targetTree.createFile(mimeType, src.name) ?: return null
        context.contentResolver.openOutputStream(created.uri)?.use { out ->
            src.inputStream().use { input -> input.copyTo(out) }
        }
        return created
    }

    fun lockSafTree(context: Context, treeUri: Uri, password: CharArray, cacheDir: File): DocumentFile? {
        val doc = DocumentFile.fromTreeUri(context, treeUri) ?: return null
        val staging = File(cacheDir, "saf_stage_${System.currentTimeMillis()}").apply { mkdirs() }
        return try {
            val localCopy = importSafDocumentToStaging(context, doc, staging)
            val vaultFile = VaultManager.lockTarget(localCopy, password, cacheDir)
            exportFileToSafTree(context, vaultFile, doc)
        } finally {
            VaultManager.deleteRecursively(staging)
        }
    }
}
