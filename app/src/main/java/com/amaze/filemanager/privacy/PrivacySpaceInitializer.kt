package com.amaze.filemanager.privacy

import android.content.Context
import android.util.Log
import com.amaze.filemanager.privacy.audit.AuditLogEntry
import com.amaze.filemanager.privacy.audit.AuditManager
import com.amaze.filemanager.privacy.behavior.TouchBehaviorAuthenticator
import com.amaze.filemanager.privacy.core.PrivacySpaceManager
import com.amaze.filemanager.privacy.encryption.EncryptionManager
import com.amaze.filemanager.privacy.securedelete.SecureDeleteManager
import com.amaze.filemanager.privacy.security.AuthenticationManager
import com.amaze.filemanager.privacy.security.KeystoreHelper
import com.amaze.filemanager.privacy.security.SessionManager
import com.amaze.filemanager.privacy.storage.PathMapper
import com.amaze.filemanager.privacy.storage.PrivacyStorageHelper
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 隐私空间系统初始化器
 * 
 * 统一管理所有隐私保护模块的初始化，提供单一入口点
 * 
 * 初始化顺序（有依赖关系）：
 * 1. KeystoreHelper       — 最底层，其他模块依赖密钥
 * 2. SessionManager       — 会话管理，不依赖其他模块
 * 3. PrivacyStorageHelper — 文件 I/O，不依赖其他模块
 * 4. PathMapper           — 路径映射，不依赖其他模块
 * 5. EncryptionManager    — 依赖 KeystoreHelper
 * 6. AuditManager         — 审计日志，独立数据库，不依赖其他模块
 * 7. SecureDeleteManager  — 依赖 AuditManager
 * 8. TouchBehaviorAuth    — SVM 行为认证，依赖 KeystoreHelper
 * 9. PrivacySpaceManager  — 最顶层，协调所有模块
 */
class PrivacySpaceInitializer(private val context: Context) {

    companion object {
        private const val TAG = "PrivacySpaceInitializer"

        @Volatile
        private var isInitialized = false

        // 全局组件单例
        private var keystoreHelper: KeystoreHelper? = null
        private var sessionManager: SessionManager? = null
        private var privacySpaceManager: PrivacySpaceManager? = null
        private var storageHelper: PrivacyStorageHelper? = null
        private var pathMapper: PathMapper? = null
        private var encryptionManager: EncryptionManager? = null
        private var auditManager: AuditManager? = null
        private var secureDeleteManager: SecureDeleteManager? = null
        private var behaviorAuthenticator: TouchBehaviorAuthenticator? = null
    }

    /**
     * 从 Java 代码中调用的初始化方法（异步）
     * 保持与 AppConfig.java 中现有调用方式的兼容
     */
    fun initializeAsync() {
        GlobalScope.launch(Dispatchers.Main) {
            initialize()
        }
    }

    /**
     * 初始化隐私空间系统
     * 按依赖顺序逐步初始化所有模块
     */
    suspend fun initialize(): Result<Unit> = withContext(Dispatchers.Main) {
        if (isInitialized) {
            Log.d(TAG, "隐私空间已初始化，跳过")
            return@withContext Result.success(Unit)
        }

        try {
            Log.d(TAG, "开始初始化隐私空间系统")

            // ===== 第一层：基础设施（无依赖） =====

            // 1. 初始化 Keystore 密钥管理
            keystoreHelper = KeystoreHelper(context)
            keystoreHelper?.initializeMasterKey()?.getOrThrow()
            Log.d(TAG, "✓ Keystore 初始化完成")

            // 2. 初始化会话管理器
            sessionManager = SessionManager(context)
            Log.d(TAG, "✓ 会话管理器初始化完成")

            // 3. 初始化存储助手
            storageHelper = PrivacyStorageHelper(context)
            Log.d(TAG, "✓ 存储助手初始化完成")

            // 4. 初始化路径映射器
            pathMapper = PathMapper()
            Log.d(TAG, "✓ 路径映射器初始化完成")

            // ===== 第二层：业务引擎（依赖第一层） =====

            // 5. 初始化加密管理器（依赖 KeystoreHelper）
            keystoreHelper?.let {
                encryptionManager = EncryptionManager(it)
                Log.d(TAG, "✓ 加密管理器初始化完成")
            }

            // 6. 初始化审计日志管理器（独立数据库）
            auditManager = AuditManager.getInstance(context)
            Log.d(TAG, "✓ 审计日志管理器初始化完成")

            // 7. 初始化安全删除管理器（依赖 AuditManager）
            secureDeleteManager = SecureDeleteManager.getInstance(context)
            Log.d(TAG, "✓ 安全删除管理器初始化完成")

            // 8. 初始化触摸行为认证器（依赖 KeystoreHelper）
            behaviorAuthenticator = TouchBehaviorAuthenticator(context)
            val modelLoaded = behaviorAuthenticator?.initialize() ?: false
            Log.d(TAG, "✓ 触摸行为认证器初始化完成 (模型已加载=$modelLoaded)")

            // ===== 第三层：顶层协调器（依赖所有模块） =====

            // 9. 初始化隐私空间管理器
            privacySpaceManager = PrivacySpaceManager.getInstance(context)
            privacySpaceManager?.initializePrivacySpace()?.getOrThrow()
            Log.d(TAG, "✓ 隐私空间管理器初始化完成")

            // ===== 初始化后的维护任务 =====

            // 清理过期会话
            privacySpaceManager?.cleanupExpiredSessions()

            // 清理过期审计日志
            auditManager?.cleanupOldLogs()

            // 记录系统启动日志
            auditManager?.log(
                operationType = AuditLogEntry.OP_PRIVACY_UNLOCK,
                result = AuditLogEntry.RESULT_SUCCESS,
                description = "隐私空间系统初始化完成",
                privacyDomain = AuditLogEntry.DOMAIN_PRIVACY
            )

            isInitialized = true
            Log.i(TAG, "✓✓✓ 隐私空间系统初始化成功（全部 9 个模块）")

            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "隐私空间系统初始化失败", e)
            isInitialized = false

            // 尝试记录失败日志（审计管理器可能已初始化）
            try {
                auditManager?.log(
                    operationType = AuditLogEntry.OP_PRIVACY_UNLOCK,
                    result = AuditLogEntry.RESULT_FAILED,
                    description = "初始化失败: ${e.message}",
                    privacyDomain = AuditLogEntry.DOMAIN_PRIVACY
                )
            } catch (_: Exception) { /* 审计管理器本身可能也没初始化 */ }

            Result.failure(e)
        }
    }

    // =====================================================================
    // 组件获取方法
    // =====================================================================

    /**
     * 获取隐私空间主管理器
     */
    fun getPrivacySpaceManager(): PrivacySpaceManager? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return privacySpaceManager ?: PrivacySpaceManager.getInstance(context)
    }

    /**
     * 获取认证管理器（需要 Activity 上下文）
     */
    fun getAuthenticationManager(activity: FragmentActivity): AuthenticationManager {
        return AuthenticationManager(activity)
    }

    /**
     * 获取会话管理器
     */
    fun getSessionManager(): SessionManager? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return sessionManager ?: SessionManager(context)
    }

    /**
     * 获取 Keystore 辅助类
     */
    fun getKeystoreHelper(): KeystoreHelper? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return keystoreHelper ?: KeystoreHelper(context)
    }

    /**
     * 获取存储助手
     */
    fun getStorageHelper(): PrivacyStorageHelper? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return storageHelper ?: PrivacyStorageHelper(context)
    }

    /**
     * 获取路径映射器
     */
    fun getPathMapper(): PathMapper? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return pathMapper
    }

    /**
     * 获取加密管理器
     */
    fun getEncryptionManager(): EncryptionManager? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return encryptionManager
    }

    /**
     * 获取审计日志管理器
     */
    fun getAuditManager(): AuditManager? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return auditManager ?: AuditManager.getInstance(context)
    }

    /**
     * 获取安全删除管理器
     */
    fun getSecureDeleteManager(): SecureDeleteManager? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return secureDeleteManager ?: SecureDeleteManager.getInstance(context)
    }

    /**
     * 获取触摸行为认证器
     */
    fun getBehaviorAuthenticator(): TouchBehaviorAuthenticator? {
        if (!isInitialized) Log.w(TAG, "隐私空间尚未初始化")
        return behaviorAuthenticator
    }

    // =====================================================================
    // 状态检查
    // =====================================================================

    /**
     * 检查系统是否已初始化
     */
    fun isSystemInitialized(): Boolean = isInitialized

    /**
     * 获取各模块的初始化状态（用于调试和 UI 展示）
     */
    fun getModuleStatus(): Map<String, Boolean> {
        return mapOf(
            "KeystoreHelper" to (keystoreHelper != null),
            "SessionManager" to (sessionManager != null),
            "StorageHelper" to (storageHelper != null),
            "PathMapper" to (pathMapper != null),
            "EncryptionManager" to (encryptionManager != null),
            "AuditManager" to (auditManager != null),
            "SecureDeleteManager" to (secureDeleteManager != null),
            "BehaviorAuthenticator" to (behaviorAuthenticator != null),
            "PrivacySpaceManager" to (privacySpaceManager != null)
        )
    }

    /**
     * 检查 SVM 触摸行为模型是否已训练
     */
    fun isBehaviorModelReady(): Boolean {
        return behaviorAuthenticator?.isModelReady() ?: false
    }

    // =====================================================================
    // 资源清理
    // =====================================================================

    /**
     * 清理所有资源（应用关闭时调用）
     */
    fun cleanup() {
        try {
            Log.d(TAG, "开始清理隐私空间系统资源")

            // 按初始化的逆序清理
            privacySpaceManager?.cleanup()
            behaviorAuthenticator?.cleanup()
            auditManager?.cleanup()
            sessionManager?.clearAllData()

            isInitialized = false
            Log.d(TAG, "隐私空间系统资源已全部清理")
        } catch (e: Exception) {
            Log.e(TAG, "清理资源时出错", e)
        }
    }
}
