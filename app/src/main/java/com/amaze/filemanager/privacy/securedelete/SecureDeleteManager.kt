package com.amaze.filemanager.privacy.securedelete

import android.content.Context
import android.util.Log
import com.amaze.filemanager.privacy.audit.AuditLogEntry
import com.amaze.filemanager.privacy.audit.AuditManager
import com.amaze.filemanager.privacy.core.PrivacyFile
import kotlinx.coroutines.*
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom

/**
 * 安全删除管理器
 * 
 * 论文 4.2.1：
 * "基于数据填充的文件安全删除，对目标文件的逻辑存储区域进行随机数据多轮写入，
 *  以显著提升抗恢复能力"
 * 
 * 特性：
 * - 多轮覆写（随机数据 / 全零 / 固定模式交替）
 * - 按敏感等级绑定覆写策略（S1 单轮，S2 双轮，S3 三轮）
 * - 分块写入避免内存溢出
 * - 每轮 fsync 强制刷盘
 * - 与审计日志联动（删除前写入不可回滚的意图日志）
 * - 元数据清理（缩略图、访问记录等残留引用）
 * - 异步执行 + 进度回调
 */
class SecureDeleteManager(
    private val context: Context
) {

    companion object {
        private const val TAG = "SecureDeleteManager"

        // 分块大小
        private const val BLOCK_SIZE = 1024 * 1024  // 1MB

        @Volatile
        private var instance: SecureDeleteManager? = null

        fun getInstance(context: Context): SecureDeleteManager =
            instance ?: synchronized(this) {
                instance ?: SecureDeleteManager(context.applicationContext).also { instance = it }
            }
    }

    private val auditManager = AuditManager.getInstance(context)
    private val random = SecureRandom()

    /**
     * 安全等级枚举
     * 
     * 论文 4.2.1：
     * "安全等级 + 策略模板"机制，将覆盖轮次与文件敏感等级绑定
     */
    enum class SecurityLevel(
        val passes: Int,
        val description: String
    ) {
        /** 基础：单轮随机覆写 + 系统删除（S1 低敏感文件） */
        BASIC(1, "单轮随机覆写"),

        /** 标准：双轮覆写（随机 + 全零）（S2 中敏感文件） */
        STANDARD(2, "双轮覆写（随机+全零）"),

        /** 高级：三轮覆写（随机 + 全零 + 随机）+ 元数据清理（S3 高敏感文件） */
        THOROUGH(3, "三轮覆写（随机+全零+随机）+ 元数据清理");

        companion object {
            /**
             * 根据 PrivacyFile 的敏感等级自动选择安全等级
             */
            fun fromSensitivity(sensitivityLevel: String): SecurityLevel {
                return when (sensitivityLevel) {
                    PrivacyFile.SENSITIVITY_S3 -> THOROUGH
                    PrivacyFile.SENSITIVITY_S2 -> STANDARD
                    PrivacyFile.SENSITIVITY_S1 -> BASIC
                    else -> STANDARD // 未知等级用标准
                }
            }
        }
    }

    /**
     * 安全删除结果
     */
    data class SecureDeleteResult(
        val success: Boolean,
        val filePath: String,
        val passes: Int,
        val bytesOverwritten: Long,
        val durationMs: Long,
        val error: String = ""
    )

    /**
     * 批量删除进度回调
     */
    interface BatchDeleteCallback {
        fun onFileProgress(fileName: String, fileProgress: Float)
        fun onOverallProgress(completedFiles: Int, totalFiles: Int)
        fun onFileCompleted(fileName: String, result: SecureDeleteResult)
        fun onAllCompleted(results: List<SecureDeleteResult>)
    }

    // =====================================================================
    // 一、单文件安全删除
    // =====================================================================

    /**
     * 安全删除单个文件
     * 
     * 完整流程：
     * 1. 写入删除意图日志（不可回滚）
     * 2. 多轮数据覆写
     * 3. 每轮 fsync 强制刷盘
     * 4. 执行系统删除
     * 5. 可选：清理元数据残留
     * 6. 更新审计日志状态
     * 
     * @param file 要删除的文件
     * @param securityLevel 安全等级
     * @param sensitivityLevel 敏感等级（用于审计日志）
     * @param cleanMetadata 是否清理元数据残留
     * @param progressCallback 单文件进度回调（0.0 ~ 1.0）
     */
    suspend fun secureDelete(
        file: File,
        securityLevel: SecurityLevel = SecurityLevel.STANDARD,
        sensitivityLevel: String = "",
        cleanMetadata: Boolean = securityLevel == SecurityLevel.THOROUGH,
        progressCallback: ((Float) -> Unit)? = null
    ): SecureDeleteResult = withContext(Dispatchers.IO) {
        val startTime = System.currentTimeMillis()

        if (!file.exists()) {
            return@withContext SecureDeleteResult(
                success = false,
                filePath = file.absolutePath,
                passes = 0,
                bytesOverwritten = 0L,
                durationMs = 0L,
                error = "文件不存在"
            )
        }

        // 1. 写入删除意图日志（先于任何破坏性操作）
        val operationId = auditManager.logSecureDeleteIntent(
            filePath = file.absolutePath,
            sensitivityLevel = sensitivityLevel
        )

        val fileLength = file.length()
        val totalPasses = securityLevel.passes
        var totalBytesWritten = 0L

        try {
            Log.d(TAG, "开始安全删除: ${file.name}, 等级=${securityLevel.name}, 大小=$fileLength")

            // 2. 多轮数据覆写
            RandomAccessFile(file, "rws").use { raf ->
                for (pass in 0 until totalPasses) {
                    raf.seek(0)
                    var remaining = fileLength
                    val buffer = ByteArray(minOf(BLOCK_SIZE.toLong(), fileLength).toInt().coerceAtLeast(1))

                    while (remaining > 0) {
                        val toWrite = minOf(buffer.size.toLong(), remaining).toInt()

                        // 根据轮次选择填充模式
                        fillBuffer(buffer, toWrite, pass)

                        raf.write(buffer, 0, toWrite)
                        remaining -= toWrite
                        totalBytesWritten += toWrite

                        // 计算进度：当前轮进度 + 已完成轮数
                        val passProgress = 1.0f - (remaining.toFloat() / fileLength)
                        val overallProgress = (pass + passProgress) / totalPasses
                        progressCallback?.invoke(overallProgress * 0.85f) // 覆写占 85%
                    }

                    // 3. 每轮结束强制刷盘
                    raf.fd.sync()
                    Log.d(TAG, "第 ${pass + 1}/$totalPasses 轮覆写完成")
                }
            }

            progressCallback?.invoke(0.90f)

            // 4. 清理元数据残留
            if (cleanMetadata) {
                cleanupFileMetadata(file)
            }

            progressCallback?.invoke(0.95f)

            // 5. 执行系统删除
            val deleted = file.delete()
            if (!deleted) {
                // 备选方案：清空内容后删除
                file.writeBytes(ByteArray(0))
                file.delete()
            }

            progressCallback?.invoke(1.0f)

            val duration = System.currentTimeMillis() - startTime

            // 6. 更新审计日志
            auditManager.updateSecureDeleteResult(operationId, true)

            Log.d(TAG, "安全删除完成: ${file.name}, ${totalPasses}轮, " +
                    "${totalBytesWritten}字节, ${duration}ms")

            SecureDeleteResult(
                success = true,
                filePath = file.absolutePath,
                passes = totalPasses,
                bytesOverwritten = totalBytesWritten,
                durationMs = duration
            )
        } catch (e: Exception) {
            Log.e(TAG, "安全删除失败: ${file.name}", e)

            // 更新审计日志为失败
            auditManager.updateSecureDeleteResult(operationId, false)

            // 降级为普通删除
            try {
                file.delete()
                Log.w(TAG, "降级为普通删除: ${file.name}")
            } catch (deleteError: Exception) {
                Log.e(TAG, "普通删除也失败", deleteError)
            }

            SecureDeleteResult(
                success = false,
                filePath = file.absolutePath,
                passes = totalPasses,
                bytesOverwritten = totalBytesWritten,
                durationMs = System.currentTimeMillis() - startTime,
                error = e.message ?: "未知错误"
            )
        }
    }

    /**
     * 根据敏感等级自动选择安全等级并删除
     */
    suspend fun secureDeleteAuto(
        file: File,
        sensitivityLevel: String,
        progressCallback: ((Float) -> Unit)? = null
    ): SecureDeleteResult {
        val securityLevel = SecurityLevel.fromSensitivity(sensitivityLevel)
        return secureDelete(
            file = file,
            securityLevel = securityLevel,
            sensitivityLevel = sensitivityLevel,
            progressCallback = progressCallback
        )
    }

    // =====================================================================
    // 二、批量安全删除
    // =====================================================================

    /**
     * 批量安全删除
     * 
     * @param files 文件列表（Pair: 文件 + 敏感等级）
     * @param callback 批量进度回调
     */
    suspend fun batchSecureDelete(
        files: List<Pair<File, String>>,
        callback: BatchDeleteCallback? = null
    ): List<SecureDeleteResult> = withContext(Dispatchers.IO) {
        val results = mutableListOf<SecureDeleteResult>()
        val total = files.size

        Log.d(TAG, "开始批量安全删除: $total 个文件")

        files.forEachIndexed { index, (file, sensitivity) ->
            callback?.onOverallProgress(index, total)

            val result = secureDeleteAuto(
                file = file,
                sensitivityLevel = sensitivity
            ) { fileProgress ->
                callback?.onFileProgress(file.name, fileProgress)
            }

            results.add(result)
            callback?.onFileCompleted(file.name, result)
        }

        callback?.onOverallProgress(total, total)
        callback?.onAllCompleted(results)

        val successCount = results.count { it.success }
        Log.d(TAG, "批量安全删除完成: 成功=$successCount/$total")

        results
    }

    // =====================================================================
    // 三、填充模式
    // =====================================================================

    /**
     * 根据覆写轮次选择填充模式
     * 
     * 论文 4.2.1：
     * "每块在内存中生成伪随机字节数组，连续覆盖写入 1-3 轮"
     * 
     * 轮次策略：
     * - 第 0 轮：随机数据（SecureRandom）
     * - 第 1 轮：全零填充
     * - 第 2 轮：随机数据（再次打乱）
     * - 第 3+ 轮：交替循环
     */
    private fun fillBuffer(buffer: ByteArray, length: Int, passIndex: Int) {
        when (passIndex % 3) {
            0 -> {
                // 随机数据
                random.nextBytes(buffer)
            }
            1 -> {
                // 全零
                for (i in 0 until length) {
                    buffer[i] = 0x00.toByte()
                }
            }
            2 -> {
                // 再次随机（不同的随机序列）
                random.nextBytes(buffer)
            }
        }
    }

    // =====================================================================
    // 四、元数据清理
    // =====================================================================

    /**
     * 清理文件的元数据残留
     * 
     * 论文 4.2.1：
     * "可选启用元数据清理，对缓存缩略图、最近访问记录等可能残留引用进行同步清理"
     */
    private fun cleanupFileMetadata(file: File) {
        try {
            val fileName = file.name
            val parentDir = file.parentFile

            // 1. 清理可能的缩略图缓存
            cleanupThumbnailCache(fileName)

            // 2. 清理 .thumbs 或 .thumbnails 目录中的对应文件
            cleanupThumbnailDir(parentDir, fileName)

            // 3. 清理可能的 .nomedia 相关索引
            // （Android 媒体扫描器可能缓存了文件信息）

            Log.d(TAG, "元数据清理完成: $fileName")
        } catch (e: Exception) {
            Log.w(TAG, "元数据清理部分失败（不影响主流程）", e)
        }
    }

    /**
     * 清理应用缓存目录中的缩略图
     */
    private fun cleanupThumbnailCache(fileName: String) {
        try {
            val cacheDir = context.cacheDir
            val thumbDirs = listOf(
                File(cacheDir, "image_cache"),
                File(cacheDir, "thumbnails"),
                File(cacheDir, "glide"),         // Glide 图片缓存
                File(cacheDir, "privacy_preview") // 隐私预览缓存
            )

            for (dir in thumbDirs) {
                if (dir.exists() && dir.isDirectory) {
                    dir.listFiles()?.forEach { cached ->
                        // 通过文件名部分匹配查找关联缓存
                        val nameWithoutExt = fileName.substringBeforeLast(".")
                        if (cached.name.contains(nameWithoutExt)) {
                            cached.delete()
                            Log.d(TAG, "清理缓存: ${cached.name}")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "清理缩略图缓存失败", e)
        }
    }

    /**
     * 清理目录中的 .thumbnails 子目录
     */
    private fun cleanupThumbnailDir(parentDir: File?, fileName: String) {
        if (parentDir == null) return

        try {
            val thumbsDir = File(parentDir, ".thumbnails")
            if (thumbsDir.exists() && thumbsDir.isDirectory) {
                thumbsDir.listFiles()?.forEach { thumb ->
                    val nameWithoutExt = fileName.substringBeforeLast(".")
                    if (thumb.name.contains(nameWithoutExt)) {
                        thumb.delete()
                        Log.d(TAG, "清理缩略图: ${thumb.name}")
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "清理 .thumbnails 目录失败", e)
        }
    }

    // =====================================================================
    // 五、工具方法
    // =====================================================================

    /**
     * 估算安全删除所需时间（毫秒）
     * 基于文件大小和安全等级粗略估算，供 UI 展示
     */
    fun estimateDeleteTime(fileSize: Long, securityLevel: SecurityLevel): Long {
        // 经验值：SSD/eMMC 写入速度约 100-300 MB/s
        // 保守估计 100 MB/s，加上 fsync 开销
        val writeSpeedBytesPerMs = 100_000L // 100 KB/ms
        val perPassTime = fileSize / writeSpeedBytesPerMs
        val fsyncOverhead = 200L // 每轮 fsync 约 200ms
        return (perPassTime + fsyncOverhead) * securityLevel.passes
    }

    /**
     * 获取文件的建议安全等级描述（供 UI 展示）
     */
    fun getSecurityLevelDescription(sensitivityLevel: String): String {
        val level = SecurityLevel.fromSensitivity(sensitivityLevel)
        return "${level.description}（${level.passes} 轮覆写）"
    }
}
