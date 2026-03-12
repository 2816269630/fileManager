package com.amaze.filemanager.privacy

import android.content.Context
import android.util.Log
import com.amaze.filemanager.privacy.core.PrivacySpaceManager
import com.amaze.filemanager.privacy.encryption.EncryptionManager
import com.amaze.filemanager.privacy.security.AuthenticationManager
import com.amaze.filemanager.privacy.security.KeystoreHelper
import com.amaze.filemanager.privacy.security.SessionManager
import com.amaze.filemanager.privacy.storage.PathMapper
import com.amaze.filemanager.privacy.storage.PrivacyStorageHelper
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 隐私空间系统初始化器
 * 统一管理所有隐私保护模块的初始化
 * 提供单一入口点给应用启动时调用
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
    }
    
    /**
     * 初始化隐私空间系统
     * 应在应用启动时（如AppConfig或MainActivity的onCreate中）调用
     */
    suspend fun initialize(): Result<Unit> = withContext(Dispatchers.Main) {
        if (isInitialized) {
            Log.d(TAG, "隐私空间已初始化，跳过")
            return@withContext Result.success(Unit)
        }
        
        try {
            Log.d(TAG, "开始初始化隐私空间系统")
            
            // 1. 初始化Keystore
            keystoreHelper = KeystoreHelper(context)
            keystoreHelper?.initializeMasterKey()?.getOrThrow()
            Log.d(TAG, "✓ Keystore初始化完成")
            
            // 2. 初始化会话管理器
            sessionManager = SessionManager(context)
            Log.d(TAG, "✓ 会话管理器初始化完成")
            
            // 3. 初始化存储助手
            storageHelper = PrivacyStorageHelper(context)
            Log.d(TAG, "✓ 存储助手初始化完成")
            
            // 4. 初始化路径映射
            pathMapper = PathMapper()
            Log.d(TAG, "✓ 路径映射器初始化完成")
            
            // 5. 初始化加密管理器
            keystoreHelper?.let {
                encryptionManager = EncryptionManager(it)
                Log.d(TAG, "✓ 加密管理器初始化完成")
            }
            
            // 6. 初始化隐私空间管理器
            privacySpaceManager = PrivacySpaceManager.getInstance(context)
            privacySpaceManager?.initializePrivacySpace()?.getOrThrow()
            Log.d(TAG, "✓ 隐私空间管理器初始化完成")
            
            isInitialized = true
            Log.i(TAG, "✓✓✓ 隐私空间系统初始化成功")
            
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "隐私空间系统初始化失败", e)
            isInitialized = false
            Result.failure(e)
        }
    }
    
    /**
     * 获取隐私空间主管理器
     */
    fun getPrivacySpaceManager(): PrivacySpaceManager? {
        if (!isInitialized) {
            Log.w(TAG, "隐私空间尚未初始化")
        }
        return privacySpaceManager ?: PrivacySpaceManager.getInstance(context)
    }
    
    /**
     * 获取认证管理器
     */
    fun getAuthenticationManager(activity: FragmentActivity): AuthenticationManager {
        return AuthenticationManager(activity)
    }
    
    /**
     * 获取会话管理器
     */
    fun getSessionManager(): SessionManager? {
        if (!isInitialized) {
            Log.w(TAG, "隐私空间尚未初始化")
        }
        return sessionManager ?: SessionManager(context)
    }
    
    /**
     * 获取Keystore辅助类
     */
    fun getKeystoreHelper(): KeystoreHelper? {
        if (!isInitialized) {
            Log.w(TAG, "隐私空间尚未初始化")
        }
        return keystoreHelper ?: KeystoreHelper(context)
    }
    
    /**
     * 获取存储助手
     */
    fun getStorageHelper(): PrivacyStorageHelper? {
        if (!isInitialized) {
            Log.w(TAG, "隐私空间尚未初始化")
        }
        return storageHelper ?: PrivacyStorageHelper(context)
    }
    
    /**
     * 获取路径映射器
     */
    fun getPathMapper(): PathMapper? {
        if (!isInitialized) {
            Log.w(TAG, "隐私空间尚未初始化")
        }
        return pathMapper
    }
    
    /**
     * 获取加密管理器
     */
    fun getEncryptionManager(): EncryptionManager? {
        if (!isInitialized) {
            Log.w(TAG, "隐私空间尚未初始化")
        }
        return encryptionManager
    }
    
    /**
     * 检查系统是否已初始化
     */
    fun isSystemInitialized(): Boolean = isInitialized
    
    /**
     * 清理资源（应用关闭时调用）
     */
    fun cleanup() {
        try {
            privacySpaceManager?.cleanup()
            sessionManager?.clearAllData()
            isInitialized = false
            Log.d(TAG, "隐私空间系统资源已清理")
        } catch (e: Exception) {
            Log.e(TAG, "清理资源时出错", e)
        }
    }
}
