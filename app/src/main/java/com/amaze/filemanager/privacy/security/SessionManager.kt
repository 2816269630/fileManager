package com.amaze.filemanager.privacy.security

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * 隐私空间会话管理器
 * 负责会话的创建、验证、过期等生命周期管理
 */
class SessionManager(context: Context) {
    
    companion object {
        private const val TAG = "SessionManager"
        private const val PREFS_NAME = "privacy_sessions"
        
        private const val PREF_CURRENT_SESSION_ID = "current_session_id"
        private const val PREF_SESSION_EXPIRY = "session_expiry"
        private const val PREF_SESSION_AUTH_METHOD = "session_auth_method"
        private const val PREF_LAST_AUTH_TIME = "last_auth_time"
        
        const val EXTRA_VALIDITY_WINDOW_MILLIS = 5 * 60 * 1000L // 5分钟额外有效期
    }
    
    private val encryptedPrefs: SharedPreferences by lazy {
        try {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()

            EncryptedSharedPreferences.create(
                context,
                PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
        } catch (e: Exception) {
            Log.e(TAG, "创建加密SharedPreferences失败，使用普通SharedPreferences", e)
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        }
    }
    
    /**
     * 创建会话（用户认证成功后调用）
     */
    fun createSession(
        sessionId: String,
        authMethod: String,
        validityDurationMillis: Long = 30 * 60 * 1000L // 默认30分钟
    ) {
        val currentTime = System.currentTimeMillis()
        val expiryTime = currentTime + validityDurationMillis + EXTRA_VALIDITY_WINDOW_MILLIS
        
        encryptedPrefs.edit().apply {
            putString(PREF_CURRENT_SESSION_ID, sessionId)
            putLong(PREF_SESSION_EXPIRY, expiryTime)
            putString(PREF_SESSION_AUTH_METHOD, authMethod)
            putLong(PREF_LAST_AUTH_TIME, currentTime)
            apply()
        }
        
        Log.d(TAG, "会话已创建: sessionId=$sessionId, expiry=$expiryTime")
    }
    
    /**
     * 获取当前会话ID
     */
    fun getCurrentSessionId(): String? {
        return encryptedPrefs.getString(PREF_CURRENT_SESSION_ID, null)
    }
    
    /**
     * 检查会话是否有效
     */
    fun isSessionValid(): Boolean {
        val sessionId = getCurrentSessionId() ?: return false
        val expiryTime = encryptedPrefs.getLong(PREF_SESSION_EXPIRY, 0L)
        
        if (expiryTime <= 0) return false
        
        val isValid = System.currentTimeMillis() <= expiryTime
        
        if (!isValid) {
            Log.d(TAG, "会话已过期: sessionId=$sessionId")
            clearSession()
        }
        
        return isValid
    }
    
    /**
     * 获取会话的认证方法
     */
    fun getSessionAuthMethod(): String? {
        return encryptedPrefs.getString(PREF_SESSION_AUTH_METHOD, null)
    }
    
    /**
     * 获取会话剩余有效时间（毫秒）
     */
    fun getSessionRemainingTime(): Long {
        val expiryTime = encryptedPrefs.getLong(PREF_SESSION_EXPIRY, 0L)
        val remaining = expiryTime - System.currentTimeMillis()
        return if (remaining > 0) remaining else 0L
    }
    
    /**
     * 延长会话时间
     */
    fun extendSession(additionalDurationMillis: Long = 5 * 60 * 1000L) {
        val currentExpiry = encryptedPrefs.getLong(PREF_SESSION_EXPIRY, 0L)
        val newExpiry = currentExpiry + additionalDurationMillis
        
        encryptedPrefs.edit().putLong(PREF_SESSION_EXPIRY, newExpiry).apply()
        
        Log.d(TAG, "会话已延长，新过期时间: $newExpiry")
    }
    
    /**
     * 清空当前会话
     */
    fun clearSession() {
        encryptedPrefs.edit().apply {
            remove(PREF_CURRENT_SESSION_ID)
            remove(PREF_SESSION_EXPIRY)
            remove(PREF_SESSION_AUTH_METHOD)
            remove(PREF_LAST_AUTH_TIME)
            apply()
        }
        
        Log.d(TAG, "会话已清空")
    }
    
    /**
     * 获取上次认证的时间
     */
    fun getLastAuthenticationTime(): Long {
        return encryptedPrefs.getLong(PREF_LAST_AUTH_TIME, 0L)
    }
    
    /**
     * 检查距离上次认证是否超过指定时间（用于需要重新认证的高敏感操作）
     */
    fun requiresRefreshAuth(maxAgeMillis: Long): Boolean {
        val lastAuthTime = getLastAuthenticationTime()
        if (lastAuthTime == 0L) return true
        
        return System.currentTimeMillis() - lastAuthTime > maxAgeMillis
    }
    
    /**
     * 清空所有会话数据（用于应用卸载前清理敏感信息）
     */
    fun clearAllData() {
        encryptedPrefs.edit().clear().apply()
        Log.d(TAG, "所有会话数据已清空")
    }
}
