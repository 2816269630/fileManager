package com.amaze.filemanager.privacy.core

import android.content.Context
import android.util.Log
import androidx.lifecycle.LiveData
import com.amaze.filemanager.privacy.database.PrivacyDatabase
import kotlinx.coroutines.*
import java.io.File
import java.util.concurrent.Executors
import kotlin.coroutines.CoroutineContext

/**
 * 隐私空间主管理器
 * 负责隐私空间的创建、初始化、解锁/锁定、容器管理等核心功能
 * 作为整个隐私保护模块的入口与协调中枢
 */
class PrivacySpaceManager(
    private val context: Context
) : CoroutineScope {
    
    companion object {
        private const val TAG = "PrivacySpaceManager"
        private const val PRIVACY_CONTAINER_DIR = "privacy_space"
        
        @Volatile
        private var instance: PrivacySpaceManager? = null
        
        fun getInstance(context: Context): PrivacySpaceManager =
            instance ?: synchronized(this) {
                instance ?: PrivacySpaceManager(context.applicationContext).also { instance = it }
            }
    }
    
    override val coroutineContext: CoroutineContext
        get() = Dispatchers.Main + Job()
    
    // 数据库访问
    private val database: PrivacyDatabase = PrivacyDatabase.getDatabase(context)
    
    // 当前活跃的隐私容器
    private var currentContainer: PrivacyContainer? = null
    
    // 当前活跃的认证会话
    private var currentSession: PrivacySession? = null
    
    /**
     * 初始化隐私空间系统
     * 检查容器是否已创建，如未创建则初始化
     */
    suspend fun initializePrivacySpace(): Result<PrivacyContainer> = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "初始化隐私空间")
            
            // 检查是否已有容器
            val existingContainer = database.privacyContainerDao().getFirstContainer()
            
            return@withContext if (existingContainer != null) {
                Log.d(TAG, "隐私容器已存在: ${existingContainer.containerId}")
                Result.success(existingContainer)
            } else {
                // 创建新容器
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
            if (!containerDir.exists()) {
                containerDir.mkdirs()
            }
            
            // 生成主密钥别名
            val masterKeyAlias = "privacy_master_key_${System.nanoTime()}"
            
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
     * 获取当前活跃的隐私容器
     */
    fun getCurrentContainer(): PrivacyContainer? = currentContainer
    
    /**
     * 获取所有隐私容器的LiveData
     */
    fun getAllContainers(): LiveData<List<PrivacyContainer>> {
        return database.privacyContainerDao().getAllContainers()
    }
    
    /**
     * 创建新的认证会话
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
            
            currentSession = session
            
            Log.d(TAG, "创建会话: $sessionId")
            
            Result.success(session)
        } catch (e: Exception) {
            Log.e(TAG, "创建会话失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 获取当前有效的会话
     */
    fun getCurrentValidSession(): PrivacySession? {
        return currentSession?.takeIf { it.isSessionValid() }
    }
    
    /**
     * 销毁会话（用户主动锁定隐私空间）
     */
    suspend fun invalidateSession() = withContext(Dispatchers.IO) {
        try {
            currentSession?.let {
                database.privacySessionDao().delete(it)
            }
            currentSession = null
            Log.d(TAG, "会话已销毁")
        } catch (e: Exception) {
            Log.e(TAG, "销毁会话失败", e)
        }
    }
    
    /**
     * 增加容器中暴力破解的失败次数
     */
    suspend fun recordAuthFailure(container: PrivacyContainer) = withContext(Dispatchers.IO) {
        try {
            val failedAttempts = container.failedAuthAttempts + 1
            
            // 连续失败5次则锁定30分钟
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
            
            Log.w(TAG, "认证失败次数: $failedAttempts, 锁定至: $lockedUntil")
        } catch (e: Exception) {
            Log.e(TAG, "记录认证失败失败", e)
        }
    }
    
    /**
     * 重置认证失败计数
     */
    suspend fun resetAuthFailures(container: PrivacyContainer) = withContext(Dispatchers.IO) {
        try {
            val updated = container.copy(
                failedAuthAttempts = 0,
                lockedUntil = 0L
            )
            
            database.privacyContainerDao().update(updated)
            
            Log.d(TAG, "认证失败计数已重置")
        } catch (e: Exception) {
            Log.e(TAG, "重置认证失败计数失败", e)
        }
    }
    
    /**
     * 检查容器是否被暴力破解防护锁定
     */
    fun isContainerLockedByBruteForce(container: PrivacyContainer): Boolean {
        return container.isLockedByBruteForce()
    }
    
    /**
     * 获取容器中的文件列表
     */
    fun getContainerFiles(containerId: Long): LiveData<List<PrivacyFile>> {
        return database.privacyFileDao().getFilesByContainerId(containerId)
    }
    
    /**
     * 添加文件到隐私容器
     */
    suspend fun addFileToContainer(
        privacyFile: PrivacyFile
    ): Result<Long> = withContext(Dispatchers.IO) {
        try {
            val fileId = database.privacyFileDao().insert(privacyFile)
            Log.d(TAG, "文件添加到容器: $fileId")
            Result.success(fileId)
        } catch (e: Exception) {
            Log.e(TAG, "添加文件到容器失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 从隐私容器中删除文件
     */
    suspend fun removeFileFromContainer(privacyFile: PrivacyFile): Result<Unit> = 
        withContext(Dispatchers.IO) {
            try {
                database.privacyFileDao().delete(privacyFile)
                Log.d(TAG, "文件从容器中删除: ${privacyFile.originalPath}")
                Result.success(Unit)
            } catch (e: Exception) {
                Log.e(TAG, "删除文件失败", e)
                Result.failure(e)
            }
        }
    
    /**
     * 清理资源
     */
    fun cleanup() {
        coroutineContext.cancel()
    }
}
