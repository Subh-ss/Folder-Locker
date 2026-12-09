package com.slocker.app.ui

import android.text.format.Formatter
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.slocker.app.R
import com.slocker.app.archive.ArchiveManager
import com.slocker.app.databinding.ItemFileBinding
import com.slocker.app.vault.VaultManager
import java.io.File
import java.text.DateFormat
import java.util.Date

data class FileRow(
    val file: File,
    val name: String,
    val isDirectory: Boolean,
    val isLocked: Boolean,
    val isArchive: Boolean,
    val sizeBytes: Long,
    val lastModified: Long,
    val childCount: Int = 0
) {
    companion object {
        fun fromFile(f: File): FileRow {
            val locked = f.isFile && f.name.endsWith(VaultManager.VAULT_EXTENSION)
            val archive = f.isFile && ArchiveManager.isSupportedArchive(f)
            val children = if (f.isDirectory) (f.list()?.size ?: 0) else 0
            return FileRow(
                file = f,
                name = f.name,
                isDirectory = f.isDirectory,
                isLocked = locked,
                isArchive = archive,
                sizeBytes = if (f.isFile) f.length() else 0L,
                lastModified = f.lastModified(),
                childCount = children
            )
        }
    }
}

class FileAdapter(
    private val onItemClick: (FileRow) -> Unit,
    private val onMoreClick: (FileRow, View) -> Unit
) : ListAdapter<FileRow, FileAdapter.VH>(DIFF) {

    inner class VH(private val binding: ItemFileBinding) : RecyclerView.ViewHolder(binding.root) {
        fun bind(item: FileRow) {
            binding.itemName.text = item.name
            val ctx = binding.root.context
            val dateStr = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(item.lastModified))
            binding.itemMeta.text = when {
                item.isLocked -> "Locked vault • ${Formatter.formatShortFileSize(ctx, item.sizeBytes)} • $dateStr"
                item.isDirectory -> "${item.childCount} items • $dateStr"
                else -> "${Formatter.formatShortFileSize(ctx, item.sizeBytes)} • $dateStr"
            }

            val iconRes = when {
                item.isLocked -> R.drawable.ic_folder
                item.isDirectory -> R.drawable.ic_folder
                item.isArchive -> R.drawable.ic_archive
                else -> R.drawable.ic_file
            }
            binding.itemIcon.setImageResource(iconRes)
            binding.lockBadge.visibility = if (item.isLocked) View.VISIBLE else View.GONE

            binding.root.setOnClickListener { onItemClick(item) }
            binding.root.setOnLongClickListener {
                onMoreClick(item, binding.moreBtn)
                true
            }
            binding.moreBtn.setOnClickListener { onMoreClick(item, it) }
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
        val binding = ItemFileBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return VH(binding)
    }

    override fun onBindViewHolder(holder: VH, position: Int) = holder.bind(getItem(position))

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<FileRow>() {
            override fun areItemsTheSame(a: FileRow, b: FileRow): Boolean = a.file.path == b.file.path
            override fun areContentsTheSame(a: FileRow, b: FileRow): Boolean = a == b
        }
    }
}
