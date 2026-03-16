package com.amaze.filemanager.privacy.core

import android.content.Context
import android.util.Log
import androidx.lifecycle.LiveData
import com.amaze.filemanager.privacy.database.PrivacyDatabase
import com.amaze.filemanager.privacy.encryption.EncryptionManager
import com.amaze.filemanager.privacy.security.KeystoreHelper
import com.amaze.filemanager.privacy.security.SessionManager
import com.amaze.filemanager.privacy.storage.PathMapper
import com.amaze.filemanager.privacy.storage.PrivacyStorageHelper
import kotlinx.coroutines.*
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.SecureRandom
import kotlin.coroutines.CoroutineContext

/**
 * 隐私空间主管理器
 * 
 * 负责隐私空间的完整生命周期管理：
 * - 容器创建与初始化
 * - 文件加密迁入（主空间 → 隐私空间）
 * - 文件解密迁出（隐私空间 → 主空间）
 * - 会话管理与认证校验
 * - 暴力破解防护
 * - 原文件安全删除
 * 
 * 作为整个隐私保护模块的入口与协调中枢
 */
class PrivacySpaceManager(
    private val context: Context
) : CoroutineScope {

    companion object {
        private const val TAG = "PrivacySpaceManager"
        private const val PRIVACY_CONTAINER_DIR = "privacy_space"

        // 安全删除覆写轮数
        private const val SECURE_DELETE_PASSES = 3

        @Volatile
        private var instance: PrivacySpaceManager? = null

        fun getInstance(context: Context): PrivacySpaceManager =
            instance ?: synchronized(this) {
                instance ?: PrivacySpaceManager(context.applicationContext).also { instance = it }
            }
    }

    private val job = Job()

    override val coroutineContext: CoroutineContext
        get() = Dispatchers.Main + job

    // 核心组件
    private val database: PrivacyDatabase = PrivacyDatabase.getDatabase(context)
    private val keystoreHelper: KeystoreHelper = KeystoreHelper(context)
    private val encryptionManager: EncryptionManager = EncryptionManager(keystoreHelper)
    private val storageHelper: PrivacyStorageHelper = PrivacyStorageHelper(context)
    private val pathMapper: PathMapper = PathMapper()
    private val sessionManager: SessionManager = SessionManager(context)

    // 当前活跃的隐私容器
    private var currentContainer: PrivacyContainer? = null

    // =====================================================================
    // 一、容器初始化与管理
    // =====================================================================

    /**
     * 初始化隐私空间系统
     * 检查容器是否已创建，如未创建则初始化
     */
    suspend fun initializePrivacySpace(): Result<PrivacyContainer> = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "初始化隐私空间")

            val existingContainer = database.privacyContainerDao().getFirstContainer()

            if (existingContainer != null) {
                currentContainer = existingContainer
                Log.d(TAG, "隐私容器已存在: ${existingContainer.containerId}")

                // 确保容器目录存在
                ensureContainerDirectory(existingContainer.containerPath)

                // 确保密钥存在
                keystoreHelper.initializeMasterKey()

                Result.success(existingContainer)
            } else {
                createNewContainer()
            }
        } catch (e: Exception) {
            Log.e(TAG, "初始化隐私空间失败", e)
            Result.failure(e)
        }
    }

    /**
     * 创建新的隐私容器
     */
    private suspend fun createNewContainer(): Result<PrivacyContainer> = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "创建新的隐私容器")

            // 创建容器目录
            val containerDir = File(context.filesDir, PRIVACY_CONTAINER_DIR)
            ensureContainerDirectory(containerDir.absolutePath)

            // 初始化主密钥
            val masterKeyAlias = keystoreHelper.initializeMasterKey().getOrThrow()

            // 创建容器对象
            val newContainer = PrivacyContainer.createDefault(
                name = "Privacy Space",
                containerPath = containerDir.absolutePath,
                masterKeyAlias = masterKeyAlias
            )

            // 保存到数据库
            val containerId = database.privacyContainerDao().insert(newContainer)
            currentContainer = newContainer.copy(id = containerId)

            Log.d(TAG, "隐私容器创建成功: ${newContainer.containerId}")
            Result.success(currentContainer!!)
        } catch (e: Exception) {
            Log.e(TAG, "创建隐私容器失败", e)
            Result.failure(e)
        }
    }

    /**
     * 确保容器目录存在
     */
    private fun ensureContainerDirectory(path: String) {
        val dir = File(path)
        if (!dir.exists()) {
            dir.mkdirs()
            Log.d(TAG, "容器目录已创建: $path")
        }
    }

    /**
     * 获取当前活跃的隐私容器
     */
    fun getCurrentContainer(): PrivacyContainer? = currentContainer

    /**
     * 获取所有隐私容器的 LiveData
     */
    fun getAllContainers(): LiveData<List<PrivacyContainer>> {
        return database.privacyContainerDao().getAllContainers()
    }

    // =====================================================================
    // 二、会话与认证管理
    // =====================================================================

    /**
     * 检查当前是否有有效会话
     * 所有敏感操作前必须调用此方法
     */
    fun hasValidSession(): Boolean {
        return sessionManager.isSessionValid()
    }

    /**
     * 检查高敏感操作是否需要重新认证
     * 即使会话有效，距上次认证超过指定时间也需重新验证
     * 
     * @param maxAgeMillis 最大认证年龄，默认 5 分钟
     */
    fun requiresReauth(maxAgeMillis: Long = 5 * 60 * 1000L): Boolean {
        if (!hasValidSession()) return true
        return sessionManager.requiresRefreshAuth(maxAgeMillis)
    }

    /**
     * 创建新的认证会话（认证成功后调用）
     */
    suspend fun createSession(
        container: PrivacyContainer,
        authMethod: String
    ): Result<PrivacySession> = withContext(Dispatchers.IO) {
        try {
            val sessionId = "session_${System.nanoTime()}"
            val now = System.currentTimeMillis()

            val session = PrivacySession(
                sessionId = sessionId,
                containerId = container.id,
                createdAt = now,
                expiresAt = now + PrivacySession.SESSION_VALIDITY_MILLIS,
                authMethod = authMethod
            )

            database.privacySessionDao().insert(session)

            // 同步更新 SessionManager 中的会话
            sessionManager.createSession(sessionId, authMethod)

            // 重置认证失败计数
            resetAuthFailures(container)

            Log.d(TAG, "会话已创建: $sessionId")
            Result.success(session)
        } catch (e: Exception) {
            Log.e(TAG, "创建会话失败", e)
            Result.failure(e)
        }
    }

    /**
     * 销毁会话（用户主动锁定隐私空间）
     */
    suspend fun lockPrivacySpace() = withContext(Dispatchers.IO) {
        try {
            sessionManager.clearSession()

            // 更新容器状态为 LOCKED
            currentContainer?.let { container ->
                val locked = container.copy(status = PrivacyContainer.STATUS_LOCKED)
                database.privacyContainerDao().update(locked)
                currentContainer = locked
            }

            Log.d(TAG, "隐私空间已锁定")
        } catch (e: Exception) {
            Log.e(TAG, "锁定隐私空间失败", e)
        }
    }

    /**
     * 解锁隐私空间（认证成功后调用）
     */
    suspend fun unlockPrivacySpace(authMethod: String): Result<PrivacySession> {
        val container = currentContainer
            ?: return Result.failure(IllegalStateException("隐私容器未初始化"))

        // 检查是否被暴力破解防护锁定
        if (container.isLockedByBruteForce()) {
            val remainMs = container.lockedUntil - System.currentTimeMillis()
            val remainMin = (remainMs / 60000) + 1
            return Result.failure(
                SecurityException("容器已被锁定，请 ${remainMin} 分钟后再试")
            )
        }

        // 更新容器状态为 ACTIVE
        val active = container.copy(status = PrivacyContainer.STATUS_ACTIVE)
        withContext(Dispatchers.IO) {
            database.privacyContainerDao().update(active)
        }
        currentContainer = active

        // 创建会话
        return createSession(active, authMethod)
    }

    // =====================================================================
    // 三、暴力破解防护
    // =====================================================================

    /**
     * 记录认证失败
     */
    suspend fun recordAuthFailure(container: PrivacyContainer) = withContext(Dispatchers.IO) {
        try {
            val failedAttempts = container.failedAuthAttempts + 1

            // 连续失败 5 次则锁定 30 分钟
            val lockedUntil = if (failedAttempts >= 5) {
                System.currentTimeMillis() + 30 * 60 * 1000L
            } else {
                container.lockedUntil
            }

            val updated = container.copy(
                failedAuthAttempts = failedAttempts,
                lockedUntil = lockedUntil
            )

            database.privacyContainerDao().update(updated)
            currentContainer = updated

            Log.w(TAG, "认证失败次数: $failedAttempts, 锁定至: $lockedUntil")
        } catch (e: Exception) {
            Log.e(TAG, "记录认证失败异常", e)
        }
    }

    /**
     * 重置认证失败计数
     */
    private suspend fun resetAuthFailures(container: PrivacyContainer) = withContext(Dispatchers.IO) {
        try {
            val updated = container.copy(
                failedAuthAttempts = 0,
                lockedUntil = 0L
            )
            database.privacyContainerDao().update(updated)
            currentContainer = updated
        } catch (e: Exception) {
            Log.e(TAG, "重置认证失败计数异常", e)
        }
    }

    // =====================================================================
    // 四、文件加密迁入（核心功能）
    // =====================================================================

    /**
     * 将文件从主空间迁入隐私空间
     * 
     * 完整流程（论文 3.1.2）：
     * 1. 会话有效性校验
     * 2. 文件类型识别与敏感度评估
     * 3. 决定加密策略
     * 4. 加密文件写入容器
     * 5. 记录元数据到数据库
     * 6. 安全删除原文件
     * 
     * @param sourceFile 原始文件
     * @param progressCallback 进度回调（0.0 ~ 1.0）
     * @return 成功返回 PrivacyFile 元数据
     */
    suspend fun moveFileToPrivacySpace(
        sourceFile: File,
        progressCallback: ((Float) -> Unit)? = null
    ): Result<PrivacyFile> = withContext(Dispatchers.IO) {
        try {
            // 1. 会话校验
            if (!hasValidSession()) {
                return@withContext Result.failure(
                    SecurityException("会话无效或已过期，请重新认证")
                )
            }

            val container = currentContainer
                ?: return@withContext Result.failure(
                    IllegalStateException("隐私容器未初始化")
                )

            // 验证源文件
            if (!sourceFile.exists() || !sourceFile.isFile) {
                return@withContext Result.failure(
                    IllegalArgumentException("源文件不存在: ${sourceFile.absolutePath}")
                )
            }

            // 检查是否已存在
            val existing = database.privacyFileDao().getFileByOriginalPath(sourceFile.absolutePath)
            if (existing != null && !existing.isDeleted) {
                return@withContext Result.failure(
                    IllegalStateException("文件已在隐私空间中: ${sourceFile.name}")
                )
            }

            Log.d(TAG, "开始迁入文件: ${sourceFile.name} (${sourceFile.length()} bytes)")

            // 2-3. 自动识别类型、评估敏感度、决定策略并加密
            val encryptedFileName = pathMapper.generateEncryptedPath(
                sourceFile.absolutePath,
                container.containerId
            )
            val destFile = File(container.containerPath, encryptedFileName)

            // 4. 执行加密
            val encInfo = encryptionManager.encryptFileAuto(
                sourceFile = sourceFile,
                destFile = destFile,
                keyAlias = container.masterKeyAlias,
                progressCallback = { progress ->
                    // 加密占总进度的 80%
                    progressCallback?.invoke(progress * 0.8f)
                }
            ).getOrElse {
                // 加密失败，清理已生成的文件
                destFile.delete()
                return@withContext Result.failure(it)
            }

            // 5. 记录元数据到数据库
            val now = System.currentTimeMillis()
            val privacyFile = PrivacyFile(
                containerId = container.id,
                originalPath = sourceFile.absolutePath,
                encryptedPath = destFile.absolutePath,
                mimeType = encInfo.mimeType,
                originalSize = encInfo.originalSize,
                encryptedSize = encInfo.encryptedSize,
                sensitivityLevel = encInfo.sensitivityLevel,
                encryptionPolicyId = encInfo.policyId,
                encryptionIv = encInfo.ivString,
                hash = encInfo.hash,
                uploadedAt = now,
                lastAccessedAt = now,
                modifiedAt = now
            )

            val fileId = database.privacyFileDao().insert(privacyFile)
            val savedFile = privacyFile.copy(id = fileId)

            progressCallback?.invoke(0.85f)

            // 6. 安全删除原文件
            secureDeleteFile(sourceFile)

            progressCallback?.invoke(0.95f)

            // 7. 更新容器统计信息
            updateContainerStats(container)

            progressCallback?.invoke(1.0f)

            Log.d(TAG, "文件迁入完成: ${sourceFile.name} → ${destFile.name}")
            Log.d(TAG, "  类型=${encInfo.mimeType}, 敏感度=${encInfo.sensitivityLevel}, 策略=${encInfo.policyId}")

            Result.success(savedFile)
        } catch (e: Exception) {
            Log.e(TAG, "文件迁入失败: ${sourceFile.name}", e)
            Result.failure(e)
        }
    }

    /**
     * 批量迁入文件
     * 
     * @param files 要迁入的文件列表
     * @param progressCallback 总体进度回调
     * @return 每个文件的迁入结果
     */
    suspend fun moveFilesToPrivacySpace(
        files: List<File>,
        progressCallback: ((Float) -> Unit)? = null
    ): List<Result<PrivacyFile>> = withContext(Dispatchers.IO) {
        val results = mutableListOf<Result<PrivacyFile>>()
        val total = files.size

        files.forEachIndexed { index, file ->
            val result = moveFileToPrivacySpace(file) { fileProgress ->
                val overallProgress = (index + fileProgress) / total
                progressCallback?.invoke(overallProgress)
            }
            results.add(result)
        }

        progressCallback?.invoke(1.0f)
        results
    }

    // =====================================================================
    // 五、文件解密迁出
    // =====================================================================

    /**
     * 将文件从隐私空间解密并迁出到指定位置
     * 
     * 流程（论文 3.1.2 逆向）：
     * 1. 会话有效性校验（迁出为高敏感操作，需要二次认证检查）
     * 2. 从数据库获取文件元数据
     * 3. 解密文件到目标位置
     * 4. 可选：从隐私空间删除源文件
     * 
     * @param privacyFile 隐私文件元数据
     * @param destDir 目标目录
     * @param removeFromContainer 是否从隐私空间中删除
     * @param progressCallback 进度回调
     */
    suspend fun moveFileFromPrivacySpace(
        privacyFile: PrivacyFile,
        destDir: File,
        removeFromContainer: Boolean = false,
        progressCallback: ((Float) -> Unit)? = null
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            // 1. 会话校验（迁出属于高敏感操作，检查是否需要重新认证）
            if (requiresReauth()) {
                return@withContext Result.failure(
                    SecurityException("迁出操作需要重新认证")
                )
            }

            val container = currentContainer
                ?: return@withContext Result.failure(
                    IllegalStateException("隐私容器未初始化")
                )

            // 验证加密文件存在
            val encryptedFile = File(privacyFile.encryptedPath)
            if (!encryptedFile.exists()) {
                return@withContext Result.failure(
                    FileNotFoundException("加密文件不存在: ${privacyFile.encryptedPath}")
                )
            }

            // 2. 确定目标文件路径
            destDir.mkdirs()
            val originalName = File(privacyFile.originalPath).name
            val destFile = File(destDir, originalName)

            Log.d(TAG, "开始迁出文件: ${privacyFile.encryptedPath} → ${destFile.absolutePath}")

            // 3. 解密文件
            encryptionManager.decryptFile(
                encryptedFile = encryptedFile,
                destFile = destFile,
                keyAlias = container.masterKeyAlias,
                ivString = privacyFile.encryptionIv,
                policy = privacyFile.encryptionPolicyId,
                progressCallback = { progress ->
                    progressCallback?.invoke(progress * 0.9f)
                }
            ).getOrElse {
                destFile.delete() // 解密失败，清理半成品
                return@withContext Result.failure(it)
            }

            // 4. 验证解密后的文件完整性
            if (privacyFile.hash.isNotEmpty()) {
                val decryptedHash = encryptionManager.calculateFileHash(destFile).getOrDefault("")
                if (decryptedHash != privacyFile.hash) {
                    Log.w(TAG, "文件完整性校验失败: 期望=${privacyFile.hash}, 实际=$decryptedHash")
                    // 不删除目标文件，让用户决定
                }
            }

            // 5. 可选：从隐私空间删除
            if (removeFromContainer) {
                removeFileFromContainer(privacyFile)
            }

            // 6. 更新最后访问时间
            val updated = privacyFile.copy(lastAccessedAt = System.currentTimeMillis())
            database.privacyFileDao().update(updated)

            progressCallback?.invoke(1.0f)

            Log.d(TAG, "文件迁出完成: ${destFile.absolutePath}")
            Result.success(destFile)
        } catch (e: Exception) {
            Log.e(TAG, "文件迁出失败", e)
            Result.failure(e)
        }
    }

    /**
     * 临时解密文件用于预览（不迁出，使用后自动清理）
     * 
     * @param privacyFile 隐私文件元数据
     * @return 临时解密文件（调用方使用后应删除）
     */
    suspend fun decryptForPreview(
        privacyFile: PrivacyFile
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            if (!hasValidSession()) {
                return@withContext Result.failure(SecurityException("会话无效"))
            }

            val container = currentContainer
                ?: return@withContext Result.failure(IllegalStateException("容器未初始化"))

            val encryptedFile = File(privacyFile.encryptedPath)
            if (!encryptedFile.exists()) {
                return@withContext Result.failure(FileNotFoundException("加密文件不存在"))
            }

            // 解密到缓存目录（临时文件）
            val cacheDir = File(context.cacheDir, "privacy_preview")
            cacheDir.mkdirs()
            val originalName = File(privacyFile.originalPath).name
            val tempFile = File(cacheDir, "preview_$originalName")

            encryptionManager.decryptFile(
                encryptedFile = encryptedFile,
                destFile = tempFile,
                keyAlias = container.masterKeyAlias,
                ivString = privacyFile.encryptionIv,
                policy = privacyFile.encryptionPolicyId
            ).getOrElse {
                tempFile.delete()
                return@withContext Result.failure(it)
            }

            // 更新访问时间
            val updated = privacyFile.copy(lastAccessedAt = System.currentTimeMillis())
            database.privacyFileDao().update(updated)

            Log.d(TAG, "临时解密预览: ${tempFile.absolutePath}")
            Result.success(tempFile)
        } catch (e: Exception) {
            Log.e(TAG, "预览解密失败", e)
            Result.failure(e)
        }
    }

    /**
     * 清理预览缓存
     */
    fun clearPreviewCache() {
        try {
            val cacheDir = File(context.cacheDir, "privacy_preview")
            if (cacheDir.exists()) {
                cacheDir.listFiles()?.forEach { it.delete() }
                Log.d(TAG, "预览缓存已清理")
            }
        } catch (e: Exception) {
            Log.e(TAG, "清理预览缓存失败", e)
        }
    }

    // =====================================================================
    // 六、文件管理
    // =====================================================================

    /**
     * 获取容器中的文件列表
     */
    fun getContainerFiles(containerId: Long): LiveData<List<PrivacyFile>> {
        return database.privacyFileDao().getFilesByContainerId(containerId)
    }

    /**
     * 按敏感等级获取文件
     */
    fun getFilesBySensitivity(containerId: Long, level: String): LiveData<List<PrivacyFile>> {
        return database.privacyFileDao().getFilesWithSensitivityLevel(containerId, level)
    }

    /**
     * 通过原始路径查找文件
     */
    suspend fun findFileByOriginalPath(originalPath: String): PrivacyFile? {
        return database.privacyFileDao().getFileByOriginalPath(originalPath)
    }

    /**
     * 检查文件是否已在隐私空间中
     */
    suspend fun isFileInPrivacySpace(originalPath: String): Boolean {
        val file = database.privacyFileDao().getFileByOriginalPath(originalPath)
        return file != null && !file.isDeleted
    }

    /**
     * 查找重复文件（基于哈希值）
     */
    suspend fun findDuplicate(hash: String, containerId: Long): PrivacyFile? {
        if (hash.isEmpty()) return null
        return database.privacyFileDao().findDuplicateByHash(hash, containerId)
    }

    /**
     * 从隐私容器中删除文件（含安全删除加密文件）
     */
    suspend fun removeFileFromContainer(
        privacyFile: PrivacyFile
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            // 安全删除加密文件
            val encryptedFile = File(privacyFile.encryptedPath)
            if (encryptedFile.exists()) {
                secureDeleteFile(encryptedFile)
            }

            // 从数据库中软删除
            database.privacyFileDao().softDelete(privacyFile.id)

            // 更新容器统计
            currentContainer?.let { updateContainerStats(it) }

            Log.d(TAG, "文件已从容器中删除: ${privacyFile.originalPath}")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "删除文件失败", e)
            Result.failure(e)
        }
    }

    // =====================================================================
    // 七、安全删除（论文 4.2.1 基础实现）
    // =====================================================================

    /**
     * 安全删除文件
     * 使用随机数据多轮覆写后再删除，防止数据恢复
     * 
     * @param file 要安全删除的文件
     * @param passes 覆写轮数（默认 3 轮）
     */
    private fun secureDeleteFile(file: File, passes: Int = SECURE_DELETE_PASSES) {
        try {
            if (!file.exists()) return

            val fileLength = file.length()
            val random = SecureRandom()

            RandomAccessFile(file, "rws").use { raf ->
                val buffer = ByteArray(
                    minOf(EncryptionManager.DEFAULT_BLOCK_SIZE.toLong(), fileLength).toInt()
                )

                repeat(passes) { pass ->
                    raf.seek(0)
                    var remaining = fileLength

                    while (remaining > 0) {
                        val toWrite = minOf(buffer.size.toLong(), remaining).toInt()

                        when (pass % 3) {
                            0 -> random.nextBytes(buffer)          // 随机数据
                            1 -> buffer.fill(0x00.toByte())        // 全零
                            2 -> random.nextBytes(buffer)          // 再次随机
                        }

                        raf.write(buffer, 0, toWrite)
                        remaining -= toWrite
                    }

                    raf.fd.sync() // 强制刷盘
                }
            }

            // 覆写完成后删除文件
            file.delete()
            Log.d(TAG, "文件已安全删除: ${file.name} ($passes 轮覆写)")
        } catch (e: Exception) {
            Log.e(TAG, "安全删除失败，降级为普通删除: ${file.name}", e)
            // 降级：普通删除
            file.delete()
        }
    }

    // =====================================================================
    // 八、容器统计信息更新
    // =====================================================================

    /**
     * 更新容器的文件计数和总大小
     */
    private suspend fun updateContainerStats(container: PrivacyContainer) {
        try {
            val fileCount = database.privacyFileDao().getFileCountInContainer(container.id)
            val totalSize = database.privacyFileDao().getTotalSizeInContainer(container.id) ?: 0L

            val updated = container.copy(
                fileCount = fileCount,
                totalSize = totalSize,
                modifiedAt = System.currentTimeMillis()
            )

            database.privacyContainerDao().update(updated)
            currentContainer = updated

            Log.d(TAG, "容器统计已更新: 文件数=$fileCount, 总大小=$totalSize")
        } catch (e: Exception) {
            Log.e(TAG, "更新容器统计失败", e)
        }
    }

    // =====================================================================
    // 九、清理与生命周期
    // =====================================================================

    /**
     * 清理过期会话
     */
    suspend fun cleanupExpiredSessions() = withContext(Dispatchers.IO) {
        try {
            val now = System.currentTimeMillis()
            database.privacySessionDao().expireSessions(now)
            // 清理 7 天前的过期会话记录
            database.privacySessionDao().deleteExpiredSessions(now - 7 * 24 * 60 * 60 * 1000L)
            Log.d(TAG, "过期会话已清理")
        } catch (e: Exception) {
            Log.e(TAG, "清理过期会话失败", e)
        }
    }

    /**
     * Java 友好的文件迁入方法（非协程，内部自行启动协程）
     * 供 ItemPopupMenu.java 等 Java 代码调用
     * 
     * @param sourceFile 源文件
     * @param onSuccess 成功回调（在主线程）
     * @param onError 失败回调（在主线程）
     */
    fun moveFileToPrivacySpaceAsync(
        sourceFile: java.io.File,
        onSuccess: Runnable,
        onError: java.util.function.Consumer<String>
    ) {
        kotlinx.coroutines.GlobalScope.launch(Dispatchers.IO) {
            try {
                val result = moveFileToPrivacySpace(sourceFile)
                withContext(Dispatchers.Main) {
                    result.onSuccess { onSuccess.run() }
                    result.onFailure { onError.accept(it.message ?: "未知错误") }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    onError.accept(e.message ?: "未知错误")
                }
            }
        }
    }

    /**
     * Java 友好的解锁方法（非协程）
     */
    fun unlockPrivacySpaceAsync(
        authMethod: String,
        onSuccess: Runnable,
        onError: java.util.function.Consumer<String>
    ) {
        kotlinx.coroutines.GlobalScope.launch(Dispatchers.IO) {
            try {
                val result = unlockPrivacySpace(authMethod)
                withContext(Dispatchers.Main) {
                    result.onSuccess { onSuccess.run() }
                    result.onFailure { onError.accept(it.message ?: "未知错误") }
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    onError.accept(e.message ?: "未知错误")
                }
            }
        }
    }

    /**
     * 清理资源（应用关闭时调用）
     */
    fun cleanup() {
        try {
            clearPreviewCache()
            sessionManager.clearSession()
            job.cancel()
            Log.d(TAG, "隐私空间资源已清理")
        } catch (e: Exception) {
            Log.e(TAG, "清理资源失败", e)
        }
    }
}
