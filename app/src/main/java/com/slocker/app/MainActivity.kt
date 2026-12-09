package com.slocker.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.webkit.MimeTypeMap
import android.widget.EditText
import android.widget.PopupMenu
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.documentfile.provider.DocumentFile
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.slocker.app.archive.ArchiveManager
import com.slocker.app.crypto.InvalidPasswordException
import com.slocker.app.databinding.ActivityMainBinding
import com.slocker.app.databinding.DialogPasswordBinding
import com.slocker.app.saf.SafHelper
import com.slocker.app.ui.FileAdapter
import com.slocker.app.ui.FileRow
import com.slocker.app.vault.TempVaultSession
import com.slocker.app.vault.VaultManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class MainActivity : AppCompatActivity() {

    private enum class FilterMode { ALL, LOCKED, ARCHIVES, FOLDERS }
    private enum class SortMode { NAME, SIZE, DATE }
    private data class ClipboardOp(val file: File, val isCut: Boolean)

    private lateinit var binding: ActivityMainBinding
    private lateinit var adapter: FileAdapter

    private val storageRoot: File = Environment.getExternalStorageDirectory()
    private var currentDir: File = storageRoot
    private var activeSession: TempVaultSession? = null
    private var filterMode: FilterMode = FilterMode.ALL
    private var sortMode: SortMode = SortMode.NAME
    private var queryText: String = ""
    private var clipboard: ClipboardOp? = null
    private var openedExternalChild = false

    private val safTreeLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val uri = result.data?.data ?: return@registerForActivityResult
        SafHelper.persistPermission(this, uri)
        handleSafDirectory(uri)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        adapter = FileAdapter(
            onItemClick = { row -> onFileClicked(row) },
            onMoreClick = { row, anchor -> showItemMenu(row, anchor) }
        )
        binding.recyclerView.layoutManager = LinearLayoutManager(this)
        binding.recyclerView.adapter = adapter

        setupControls()
        setupBackNavigation()
        checkStoragePermissions()
        handleIncomingIntent(intent)
        refreshListing()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        checkStoragePermissions()
        // If user opened a single encrypted file via FileProvider and returned, auto-relock it
        if (openedExternalChild) {
            openedExternalChild = false
            val session = activeSession
            if (session != null && session.header.entryType == "file") {
                relockActiveSessionAndReturn(session)
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        activeSession?.let { sess ->
            Thread { VaultManager.closeTemporarySession(sess, cacheDir) }.start()
            activeSession = null
        }
    }

    private fun setupControls() {
        binding.grantStorageBtn.setOnClickListener { requestAllFilesPermission() }

        binding.searchEdit.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                queryText = s?.toString()?.trim().orEmpty()
                refreshListing()
            }
            override fun afterTextChanged(s: Editable?) = Unit
        })

        binding.sortBtn.setOnClickListener { anchor ->
            PopupMenu(this, anchor).apply {
                menu.add(0, 1, 0, "Sort by Name")
                menu.add(0, 2, 1, "Sort by Size")
                menu.add(0, 3, 2, "Sort by Date")
                setOnMenuItemClickListener { item ->
                    sortMode = when (item.itemId) {
                        2 -> SortMode.SIZE
                        3 -> SortMode.DATE
                        else -> SortMode.NAME
                    }
                    refreshListing()
                    true
                }
                show()
            }
        }

        binding.filterChips.setOnCheckedStateChangeListener { _, checkedIds ->
            filterMode = when (checkedIds.firstOrNull()) {
                R.id.chipLocked -> FilterMode.LOCKED
                R.id.chipArchives -> FilterMode.ARCHIVES
                R.id.chipFolders -> FilterMode.FOLDERS
                else -> FilterMode.ALL
            }
            refreshListing()
        }

        binding.chipSaf.setOnClickListener {
            safTreeLauncher.launch(SafHelper.buildOpenTreeIntent())
        }

        binding.pasteBtn.setOnClickListener { performPaste() }

        binding.fabNew.setOnClickListener { showCreateMenu() }
    }

    private fun setupBackNavigation() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val session = activeSession
                if (session != null) {
                    val atSessionRoot = currentDir.canonicalFile == session.unlockedTarget.canonicalFile ||
                        currentDir.canonicalFile == session.sessionRoot.canonicalFile
                    if (atSessionRoot) {
                        relockActiveSessionAndReturn(session)
                        return
                    }
                }
                val parent = currentDir.parentFile
                if (currentDir != storageRoot && parent != null && parent.canRead()) {
                    currentDir = parent
                    refreshListing()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })
    }

    private fun checkStoragePermissions() {
        val granted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED
        }
        binding.permissionBanner.visibility = if (granted) View.GONE else View.VISIBLE
    }

    private fun requestAllFilesPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName")
            )
            startActivity(intent)
        } else {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE),
                1001
            )
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val uri = intent?.data ?: return
        if (uri.scheme == "file" && uri.path != null) {
            val file = File(uri.path!!)
            if (file.exists() && file.name.endsWith(VaultManager.VAULT_EXTENSION)) {
                promptAndOpenTempVault(file)
            }
        }
    }

    private fun refreshListing() {
        binding.pathText.text = if (activeSession != null) {
            "Unlocked (Auto-locks on exit): ${currentDir.name}"
        } else {
            currentDir.path
        }
        binding.pasteBtn.visibility = if (clipboard != null) View.VISIBLE else View.GONE

        val raw = currentDir.listFiles()?.map { FileRow.fromFile(it) }.orEmpty()
        val filtered = raw.filter { row ->
            val matchesQuery = queryText.isEmpty() || row.name.contains(queryText, ignoreCase = true)
            val matchesFilter = when (filterMode) {
                FilterMode.ALL -> true
                FilterMode.LOCKED -> row.isLocked
                FilterMode.ARCHIVES -> row.isArchive
                FilterMode.FOLDERS -> row.isDirectory
            }
            matchesQuery && matchesFilter
        }
        val sorted = filtered.sortedWith(
            compareByDescending<FileRow> { it.isDirectory }.then(
                when (sortMode) {
                    SortMode.NAME -> compareBy(String.CASE_INSENSITIVE_ORDER) { it.name }
                    SortMode.SIZE -> compareByDescending { it.sizeBytes }
                    SortMode.DATE -> compareByDescending { it.lastModified }
                }
            )
        )
        adapter.submitList(sorted)
    }

    private fun onFileClicked(row: FileRow) {
        when {
            row.isLocked -> promptAndOpenTempVault(row.file)
            row.isDirectory -> {
                currentDir = row.file
                refreshListing()
            }
            row.isArchive -> showArchiveActionDialog(row.file)
            else -> openExternalFile(row.file)
        }
    }

    private fun openExternalFile(file: File) {
        val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
        val ext = file.extension.lowercase()
        val mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "*/*"
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mime)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        try {
            if (activeSession != null) openedExternalChild = true
            startActivity(viewIntent)
        } catch (_: Exception) {
            Toast.makeText(this, "No app found to open ${file.name}", Toast.LENGTH_SHORT).show()
        }
    }

    private fun showItemMenu(row: FileRow, anchor: View) {
        PopupMenu(this, anchor).apply {
            if (row.isLocked) {
                menu.add(0, 1, 0, "Open Temporarily")
                menu.add(0, 2, 1, "Unlock Permanently")
            } else {
                menu.add(0, 3, 0, if (row.isDirectory) "Lock Folder" else "Lock File")
                if (row.isArchive) {
                    menu.add(0, 4, 1, "Extract Here")
                    menu.add(0, 5, 2, "View Contents")
                } else {
                    menu.add(0, 6, 1, "Compress to ZIP")
                }
            }
            menu.add(0, 7, 3, "Copy")
            menu.add(0, 8, 4, "Cut / Move")
            menu.add(0, 9, 5, "Rename")
            menu.add(0, 10, 6, "Delete")

            setOnMenuItemClickListener { item ->
                when (item.itemId) {
                    1 -> promptAndOpenTempVault(row.file)
                    2 -> promptAndUnlockVault(row.file)
                    3 -> promptAndLockTarget(row.file)
                    4 -> runBusy("Extracting ${row.name}...") {
                        val out = File(currentDir, row.name.substringBeforeLast('.'))
                        ArchiveManager.extractArchive(row.file, out)
                    }
                    5 -> showArchiveActionDialog(row.file)
                    6 -> runBusy("Compressing ${row.name}...") {
                        val dest = File(currentDir, "${row.name}.zip")
                        ArchiveManager.compressToZip(listOf(row.file), dest)
                    }
                    7 -> {
                        clipboard = ClipboardOp(row.file, isCut = false)
                        refreshListing()
                    }
                    8 -> {
                        clipboard = ClipboardOp(row.file, isCut = true)
                        refreshListing()
                    }
                    9 -> promptRename(row.file)
                    10 -> confirmDelete(row.file)
                }
                true
            }
            show()
        }
    }

    private fun showPasswordDialog(
        title: String,
        confirmRequired: Boolean,
        onSubmit: (CharArray) -> Unit
    ) {
        val dialogBinding = DialogPasswordBinding.inflate(LayoutInflater.from(this))
        dialogBinding.confirmLayout.visibility = if (confirmRequired) View.VISIBLE else View.GONE

        MaterialAlertDialogBuilder(this)
            .setTitle(title)
            .setView(dialogBinding.root)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Confirm") { _, _ ->
                val pw = dialogBinding.passwordInput.text?.toString().orEmpty()
                val pw2 = dialogBinding.confirmInput.text?.toString().orEmpty()
                if (pw.isEmpty()) {
                    toast("Password is required")
                    return@setPositiveButton
                }
                if (confirmRequired && pw != pw2) {
                    toast("Passwords do not match")
                    return@setPositiveButton
                }
                onSubmit(pw.toCharArray())
            }
            .show()
    }

    private fun promptAndLockTarget(target: File) {
        showPasswordDialog("Lock ${target.name}", confirmRequired = true) { pw ->
            runBusy("Encrypting ${target.name}...") {
                VaultManager.lockTarget(target, pw, cacheDir)
            }
        }
    }

    private fun promptAndUnlockVault(vaultFile: File) {
        showPasswordDialog("Unlock ${vaultFile.name}", confirmRequired = false) { pw ->
            runBusy("Decrypting ${vaultFile.name}...") {
                VaultManager.unlockTarget(vaultFile, pw, cacheDir)
            }
        }
    }

    private fun promptAndOpenTempVault(vaultFile: File) {
        showPasswordDialog("Open ${vaultFile.name}", confirmRequired = false) { pw ->
            val returnDir = currentDir
            setLoading(true)
            lifecycleScope.launch {
                try {
                    val session = withContext(Dispatchers.IO) {
                        VaultManager.openTemporarySession(vaultFile, pw, cacheDir)
                    }
                    activeSession = session
                    if (session.unlockedTarget.isDirectory) {
                        currentDir = session.unlockedTarget
                        refreshListing()
                    } else {
                        currentDir = returnDir
                        openExternalFile(session.unlockedTarget)
                    }
                } catch (_: InvalidPasswordException) {
                    toast("Incorrect password")
                } catch (e: Exception) {
                    toast(e.message ?: "Failed to open vault")
                } finally {
                    setLoading(false)
                }
            }
        }
    }

    private fun relockActiveSessionAndReturn(session: TempVaultSession) {
        val parentDir = session.vaultFile.parentFile ?: storageRoot
        setLoading(true)
        lifecycleScope.launch {
            val modified = withContext(Dispatchers.IO) {
                VaultManager.closeTemporarySession(session, cacheDir)
            }
            activeSession = null
            currentDir = parentDir
            setLoading(false)
            refreshListing()
            toast(if (modified) "Saved edits & re-locked" else "Re-locked ${session.vaultFile.name}")
        }
    }

    private fun showArchiveActionDialog(archive: File) {
        lifecycleScope.launch {
            val entries = withContext(Dispatchers.IO) {
                runCatching { ArchiveManager.listArchive(archive) }.getOrDefault(emptyList())
            }
            val preview = entries.take(25).joinToString("\n") {
                if (it.isDirectory) "[DIR] ${it.path}" else it.path
            }.ifEmpty { "(Empty archive)" }

            MaterialAlertDialogBuilder(this@MainActivity)
                .setTitle("${archive.name} (${entries.size} entries)")
                .setMessage(preview)
                .setPositiveButton("Extract Here") { _, _ ->
                    runBusy("Extracting ${archive.name}...") {
                        val out = File(currentDir, archive.name.substringBeforeLast('.'))
                        ArchiveManager.extractArchive(archive, out)
                    }
                }
                .setNegativeButton("Close", null)
                .show()
        }
    }

    private fun showCreateMenu() {
        val input = EditText(this).apply { hint = "New folder name" }
        MaterialAlertDialogBuilder(this)
            .setTitle("Create Folder")
            .setView(input)
            .setPositiveButton("Create") { _, _ ->
                val name = input.text.toString().trim()
                if (name.isNotEmpty()) {
                    File(currentDir, name).mkdirs()
                    refreshListing()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun promptRename(target: File) {
        val input = EditText(this).apply { setText(target.name) }
        MaterialAlertDialogBuilder(this)
            .setTitle("Rename")
            .setView(input)
            .setPositiveButton("Save") { _, _ ->
                val newName = input.text.toString().trim()
                if (newName.isNotEmpty()) {
                    target.renameTo(File(target.parentFile, newName))
                    refreshListing()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun confirmDelete(target: File) {
        MaterialAlertDialogBuilder(this)
            .setTitle("Delete ${target.name}?")
            .setMessage("This permanently removes the selected item.")
            .setPositiveButton("Delete") { _, _ ->
                runBusy("Deleting...") { VaultManager.deleteRecursively(target) }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun performPaste() {
        val op = clipboard ?: return
        clipboard = null
        runBusy(if (op.isCut) "Moving..." else "Copying...") {
            if (op.isCut) ArchiveManager.moveItem(op.file, currentDir)
            else ArchiveManager.copyItem(op.file, currentDir)
        }
    }

    private fun handleSafDirectory(treeUri: Uri) {
        val doc = DocumentFile.fromTreeUri(this, treeUri) ?: return
        val items = arrayOf("Lock SAF folder into ${doc.name}.locked", "Copy folder contents to current directory")
        MaterialAlertDialogBuilder(this)
            .setTitle("SAF Folder: ${doc.name}")
            .setItems(items) { _, which ->
                if (which == 0) {
                    showPasswordDialog("Lock ${doc.name}", confirmRequired = true) { pw ->
                        runBusy("Encrypting SAF folder...") {
                            SafHelper.lockSafTree(this@MainActivity, treeUri, pw, cacheDir)
                        }
                    }
                } else {
                    runBusy("Importing SAF folder...") {
                        SafHelper.importSafDocumentToStaging(this@MainActivity, doc, currentDir)
                    }
                }
            }
            .show()
    }

    private fun runBusy(label: String, block: suspend () -> Unit) {
        setLoading(true)
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) { block() }
                refreshListing()
            } catch (_: InvalidPasswordException) {
                toast("Incorrect password")
            } catch (e: Exception) {
                toast(e.message ?: "$label failed")
            } finally {
                setLoading(false)
            }
        }
    }

    private fun setLoading(loading: Boolean) {
        binding.progressBar.visibility = if (loading) View.VISIBLE else View.GONE
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}
