package com.amaze.filemanager.ui.activities

import android.os.Bundle
import android.util.Log
import android.view.MenuItem
import android.view.View
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.Toolbar
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.amaze.filemanager.R
import com.amaze.filemanager.privacy.PrivacySpaceInitializer
import com.amaze.filemanager.privacy.core.PrivacyFile
import com.amaze.filemanager.privacy.core.PrivacySession
import com.amaze.filemanager.privacy.security.AuthenticationManager
import com.google.android.material.floatingactionbutton.FloatingActionButton
import kotlinx.coroutines.*
import java.io.File
import java.text.SimpleDateFormat
import java.util.*

/**
 * 隐私空间主界面
 * 
 * 功能：
 * - 进入时触发生物认证
 * - 认证通过后显示隐私文件列表
 * - 支持文件预览、迁出、安全删除
 * - 显示容器统计信息
 */
class PrivacySpaceActivity : AppCompatActivity() {

    companion object {
        private const val TAG = "PrivacySpaceActivity"
    }

    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private lateinit var initializer: PrivacySpaceInitializer

    // UI 组件
    private lateinit var toolbar: Toolbar
    private lateinit var recyclerView: RecyclerView
    private lateinit var emptyView: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var statusText: TextView
    private lateinit var fileCountText: TextView

    // 状态
    private var isAuthenticated = false
    private var fileList = mutableListOf<PrivacyFile>()
    private var adapter: PrivacyFileAdapter? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_privacy_space)

        initializer = PrivacySpaceInitializer(this)

        initViews()
        setupToolbar()

        // 进入时立即触发认证
        startAuthentication()
    }

    private fun initViews() {
        toolbar = findViewById(R.id.privacy_toolbar)
        recyclerView = findViewById(R.id.privacy_file_list)
        emptyView = findViewById(R.id.privacy_empty_view)
        progressBar = findViewById(R.id.privacy_progress)
        statusText = findViewById(R.id.privacy_status)
        fileCountText = findViewById(R.id.privacy_file_count)

        recyclerView.layoutManager = LinearLayoutManager(this)
        adapter = PrivacyFileAdapter(fileList) { privacyFile, action ->
            handleFileAction(privacyFile, action)
        }
        recyclerView.adapter = adapter

        // 隐藏内容，等认证通过后显示
        recyclerView.visibility = View.GONE
        emptyView.visibility = View.GONE
        statusText.text = "请进行身份验证以访问隐私空间"
    }

    private fun setupToolbar() {
        setSupportActionBar(toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = "隐私空间"
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            onBackPressed()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    // =================================================================
    // 认证流程
    // =================================================================

    private fun startAuthentication() {
        val authManager = initializer.getAuthenticationManager(this)

        statusText.text = "正在验证身份..."
        progressBar.visibility = View.VISIBLE

        authManager.authenticate(
            title = "解锁隐私空间",
            subtitle = "请使用指纹或面部识别",
            description = "验证身份后可访问加密文件",
            callback = object : AuthenticationManager.BiometricAuthCallback {
                override fun onAuthenticationSucceeded() {
                    runOnUiThread {
                        onAuthSuccess()
                    }
                }

                override fun onAuthenticationFailed() {
                    runOnUiThread {
                        statusText.text = "认证失败，请重试"
                        progressBar.visibility = View.GONE

                        // 记录认证失败
                        scope.launch {
                            val container = initializer.getPrivacySpaceManager()?.getCurrentContainer()
                            container?.let {
                                initializer.getPrivacySpaceManager()?.recordAuthFailure(it)
                            }
                            initializer.getAuditManager()?.logAuthEvent(
                                success = false,
                                authMethod = "BIOMETRIC"
                            )
                        }
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    runOnUiThread {
                        statusText.text = "认证错误: $errString"
                        progressBar.visibility = View.GONE
                        Toast.makeText(
                            this@PrivacySpaceActivity,
                            "认证失败: $errString",
                            Toast.LENGTH_SHORT
                        ).show()
                    }
                }
            }
        )
    }

    private fun onAuthSuccess() {
        isAuthenticated = true
        progressBar.visibility = View.GONE
        statusText.text = "认证成功"

        Log.d(TAG, "认证成功，加载隐私空间")

        // 记录认证成功 + 创建会话
        scope.launch {
            val manager = initializer.getPrivacySpaceManager()
            manager?.unlockPrivacySpace(PrivacySession.AUTH_METHOD_BIOMETRIC)

            initializer.getAuditManager()?.logAuthEvent(
                success = true,
                authMethod = "BIOMETRIC"
            )

            // 加载文件列表
            loadPrivacyFiles()
        }
    }

    // =================================================================
    // 文件列表加载
    // =================================================================

    private fun loadPrivacyFiles() {
        val manager = initializer.getPrivacySpaceManager() ?: return
        val container = manager.getCurrentContainer() ?: return

        // 使用 LiveData 观察文件列表变化
        manager.getContainerFiles(container.id).observe(this) { files ->
            fileList.clear()
            fileList.addAll(files)
            adapter?.notifyDataSetChanged()

            if (files.isEmpty()) {
                recyclerView.visibility = View.GONE
                emptyView.visibility = View.VISIBLE
                emptyView.text = "隐私空间为空\n\n在文件管理器中长按文件\n选择「移入隐私空间」添加文件"
                statusText.text = "隐私空间已解锁"
            } else {
                recyclerView.visibility = View.VISIBLE
                emptyView.visibility = View.GONE
                statusText.text = "隐私空间已解锁"
            }

            fileCountText.text = "${files.size} 个加密文件"
            fileCountText.visibility = View.VISIBLE
        }
    }

    // =================================================================
    // 文件操作
    // =================================================================

    private fun handleFileAction(privacyFile: PrivacyFile, action: String) {
        if (!isAuthenticated) {
            Toast.makeText(this, "请先完成身份验证", Toast.LENGTH_SHORT).show()
            return
        }

        when (action) {
            "preview" -> previewFile(privacyFile)
            "export" -> exportFile(privacyFile)
            "delete" -> deleteFile(privacyFile)
            "info" -> showFileInfo(privacyFile)
        }
    }

    private fun previewFile(privacyFile: PrivacyFile) {
        progressBar.visibility = View.VISIBLE
        statusText.text = "正在解密预览..."

        scope.launch {
            val result = initializer.getPrivacySpaceManager()?.decryptForPreview(privacyFile)
            
            withContext(Dispatchers.Main) {
                progressBar.visibility = View.GONE

                result?.onSuccess { tempFile ->
                    statusText.text = "预览文件已准备"
                    // 用系统默认应用打开临时文件
                    try {
                        val uri = androidx.core.content.FileProvider.getUriForFile(
                            this@PrivacySpaceActivity,
                            "${packageName}",
                            tempFile
                        )
                        val intent = android.content.Intent(android.content.Intent.ACTION_VIEW)
                        intent.setDataAndType(uri, privacyFile.mimeType)
                        intent.addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        startActivity(intent)
                    } catch (e: Exception) {
                        Toast.makeText(
                            this@PrivacySpaceActivity,
                            "无法打开文件: ${e.message}",
                            Toast.LENGTH_SHORT
                        ).show()
                    }

                    initializer.getAuditManager()?.logFileOperation(
                        operationType = com.amaze.filemanager.privacy.audit.AuditLogEntry.OP_PREVIEW_DECRYPT,
                        filePath = privacyFile.originalPath,
                        isPrivacySpace = true,
                        sensitivityLevel = privacyFile.sensitivityLevel
                    )
                }?.onFailure { error ->
                    statusText.text = "预览失败"
                    Toast.makeText(
                        this@PrivacySpaceActivity,
                        "解密失败: ${error.message}",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun exportFile(privacyFile: PrivacyFile) {
        // 迁出需要二次确认
        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("导出文件")
            .setMessage("确定要将「${File(privacyFile.originalPath).name}」从隐私空间导出吗？\n\n导出后文件将以明文形式保存到 Download 目录。")
            .setPositiveButton("导出") { _, _ ->
                performExport(privacyFile)
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun performExport(privacyFile: PrivacyFile) {
        progressBar.visibility = View.VISIBLE
        statusText.text = "正在导出..."

        scope.launch {
            val destDir = android.os.Environment.getExternalStoragePublicDirectory(
                android.os.Environment.DIRECTORY_DOWNLOADS
            )

            val result = initializer.getPrivacySpaceManager()?.moveFileFromPrivacySpace(
                privacyFile = privacyFile,
                destDir = destDir,
                removeFromContainer = false
            )

            withContext(Dispatchers.Main) {
                progressBar.visibility = View.GONE

                result?.onSuccess { file ->
                    statusText.text = "导出成功"
                    Toast.makeText(
                        this@PrivacySpaceActivity,
                        "已导出到: ${file.absolutePath}",
                        Toast.LENGTH_LONG
                    ).show()

                    initializer.getAuditManager()?.logFileOperation(
                        operationType = com.amaze.filemanager.privacy.audit.AuditLogEntry.OP_MOVE_FROM_PRIVACY,
                        filePath = privacyFile.originalPath,
                        isPrivacySpace = true,
                        sensitivityLevel = privacyFile.sensitivityLevel
                    )
                }?.onFailure { error ->
                    statusText.text = "导出失败"
                    Toast.makeText(
                        this@PrivacySpaceActivity,
                        "导出失败: ${error.message}",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun deleteFile(privacyFile: PrivacyFile) {
        val fileName = File(privacyFile.originalPath).name
        val securityDesc = initializer.getSecureDeleteManager()
            ?.getSecurityLevelDescription(privacyFile.sensitivityLevel) ?: "标准删除"

        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("安全删除")
            .setMessage("确定要安全删除「$fileName」吗？\n\n删除方式: $securityDesc\n\n此操作不可恢复！")
            .setPositiveButton("安全删除") { _, _ ->
                performSecureDelete(privacyFile)
            }
            .setNegativeButton("取消", null)
            .show()
    }

    private fun performSecureDelete(privacyFile: PrivacyFile) {
        progressBar.visibility = View.VISIBLE
        statusText.text = "正在安全删除..."

        scope.launch {
            val result = initializer.getPrivacySpaceManager()?.removeFileFromContainer(privacyFile)

            withContext(Dispatchers.Main) {
                progressBar.visibility = View.GONE

                result?.onSuccess {
                    statusText.text = "已安全删除"
                    Toast.makeText(
                        this@PrivacySpaceActivity,
                        "文件已安全删除",
                        Toast.LENGTH_SHORT
                    ).show()
                }?.onFailure { error ->
                    statusText.text = "删除失败"
                    Toast.makeText(
                        this@PrivacySpaceActivity,
                        "删除失败: ${error.message}",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    private fun showFileInfo(privacyFile: PrivacyFile) {
        val fileName = File(privacyFile.originalPath).name
        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())

        val info = """
            文件名: $fileName
            类型: ${privacyFile.mimeType}
            原始大小: ${formatFileSize(privacyFile.originalSize)}
            加密大小: ${formatFileSize(privacyFile.encryptedSize)}
            敏感等级: ${privacyFile.sensitivityLevel}
            加密策略: ${privacyFile.encryptionPolicyId}
            加入时间: ${dateFormat.format(Date(privacyFile.uploadedAt))}
            最后访问: ${dateFormat.format(Date(privacyFile.lastAccessedAt))}
        """.trimIndent()

        androidx.appcompat.app.AlertDialog.Builder(this)
            .setTitle("文件信息")
            .setMessage(info)
            .setPositiveButton("确定", null)
            .show()
    }

    private fun formatFileSize(bytes: Long): String {
        return android.text.format.Formatter.formatFileSize(this, bytes)
    }

    // =================================================================
    // 生命周期
    // =================================================================

    override fun onPause() {
        super.onPause()
        // 清理预览缓存
        initializer.getPrivacySpaceManager()?.clearPreviewCache()
    }

    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
        // 锁定隐私空间
        if (isAuthenticated) {
            CoroutineScope(Dispatchers.IO).launch {
                initializer.getPrivacySpaceManager()?.lockPrivacySpace()
            }
        }
    }
}

/**
 * 隐私文件列表适配器
 */
class PrivacyFileAdapter(
    private val files: List<PrivacyFile>,
    private val onAction: (PrivacyFile, String) -> Unit
) : RecyclerView.Adapter<PrivacyFileAdapter.ViewHolder>() {

    class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val fileName: TextView = view.findViewById(R.id.privacy_item_name)
        val fileInfo: TextView = view.findViewById(R.id.privacy_item_info)
        val sensitivityBadge: TextView = view.findViewById(R.id.privacy_item_badge)
        val btnPreview: View = view.findViewById(R.id.privacy_item_preview)
        val btnExport: View = view.findViewById(R.id.privacy_item_export)
        val btnDelete: View = view.findViewById(R.id.privacy_item_delete)
        val btnInfo: View = view.findViewById(R.id.privacy_item_info_btn)
    }

    override fun onCreateViewHolder(parent: android.view.ViewGroup, viewType: Int): ViewHolder {
        val view = android.view.LayoutInflater.from(parent.context)
            .inflate(R.layout.item_privacy_file, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val file = files[position]
        val originalName = File(file.originalPath).name

        holder.fileName.text = originalName
        holder.fileInfo.text = "${file.mimeType} · ${formatSize(file.originalSize)}"

        // 敏感等级标记
        holder.sensitivityBadge.text = file.sensitivityLevel
        holder.sensitivityBadge.setBackgroundResource(
            when (file.sensitivityLevel) {
                PrivacyFile.SENSITIVITY_S3 -> R.drawable.badge_s3
                PrivacyFile.SENSITIVITY_S2 -> R.drawable.badge_s2
                else -> R.drawable.badge_s1
            }
        )

        holder.btnPreview.setOnClickListener { onAction(file, "preview") }
        holder.btnExport.setOnClickListener { onAction(file, "export") }
        holder.btnDelete.setOnClickListener { onAction(file, "delete") }
        holder.btnInfo.setOnClickListener { onAction(file, "info") }
    }

    override fun getItemCount(): Int = files.size

    private fun formatSize(bytes: Long): String {
        return when {
            bytes < 1024 -> "$bytes B"
            bytes < 1024 * 1024 -> "${bytes / 1024} KB"
            else -> "${bytes / (1024 * 1024)} MB"
        }
    }
}
