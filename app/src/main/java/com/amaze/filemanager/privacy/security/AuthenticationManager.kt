package com.amaze.filemanager.privacy.security

import android.util.Log
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import javax.crypto.Cipher

/**
 * 生物认证管理器
 * 集成Android BiometricPrompt进行指纹/面部识别
 * 
 * 修复内容：
 * 1. 修复 setNegativeButtonText 与 DEVICE_CREDENTIAL 冲突导致的崩溃
 * 2. 新增 CryptoObject 支持，认证结果与 Keystore 密钥解封绑定
 * 3. 优化降级处理逻辑
 */
class AuthenticationManager(
    private val activity: FragmentActivity
) {
    
    companion object {
        private const val TAG = "AuthenticationManager"
    }
    
    private val executor: Executor = Executors.newSingleThreadExecutor()
    
    /**
     * 生物认证回调接口
     */
    interface BiometricAuthCallback {
        fun onAuthenticationSucceeded()
        fun onAuthenticationFailed()
        fun onAuthenticationError(errorCode: Int, errString: CharSequence)
    }
    
    /**
     * 带 CryptoObject 的认证回调接口
     * 认证成功后返回已解封的 Cipher，可直接用于 Keystore 密钥的加解密操作
     */
    interface CryptoAuthCallback {
        fun onAuthenticationSucceeded(cipher: Cipher?)
        fun onAuthenticationFailed()
        fun onAuthenticationError(errorCode: Int, errString: CharSequence)
    }
    
    /**
     * 检查设备是否支持生物认证
     */
    fun isBiometricAvailable(): Boolean {
        val biometricManager = BiometricManager.from(activity)
        
        return when (biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        )) {
            BiometricManager.BIOMETRIC_SUCCESS -> true
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> {
                Log.w(TAG, "设备未配备生物识别硬件")
                false
            }
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> {
                Log.w(TAG, "生物识别硬件暂时不可用")
                false
            }
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                Log.w(TAG, "未注册任何生物特征")
                false
            }
            else -> false
        }
    }
    
    /**
     * 启动生物认证流程（基础版，无 CryptoObject）
     * 
     * 修复说明：
     * - 使用 BIOMETRIC_STRONG | DEVICE_CREDENTIAL 作为认证方式
     * - 不设置 setNegativeButtonText（与 DEVICE_CREDENTIAL 互斥）
     * - 系统会自动提供"使用密码"降级按钮
     */
    fun authenticate(
        title: String = "身份验证",
        subtitle: String = "请使用生物特征进行验证",
        description: String = "指纹或面部识别",
        callback: BiometricAuthCallback
    ) {
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    Log.d(TAG, "认证成功")
                    callback.onAuthenticationSucceeded()
                }
                
                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    Log.w(TAG, "认证失败（单次尝试）")
                    callback.onAuthenticationFailed()
                }
                
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    Log.e(TAG, "认证错误: code=$errorCode, msg=$errString")
                    callback.onAuthenticationError(errorCode, errString)
                }
            }
        )
        
        // 修复：不同时设置 setNegativeButtonText 和 DEVICE_CREDENTIAL
        // DEVICE_CREDENTIAL 会让系统自动显示"使用密码"降级选项
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setDescription(description)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()
        
        biometricPrompt.authenticate(promptInfo)
    }
    
    /**
     * 启动带 CryptoObject 的生物认证流程（增强版）
     * 认证成功后，Cipher 被解封，可用于 Keystore 密钥的加解密
     * 
     * 注意：使用 CryptoObject 时不能包含 DEVICE_CREDENTIAL，
     * 因此需要设置 setNegativeButtonText 提供取消选项
     * 
     * @param cipher 预先初始化的 Cipher（绑定到 Keystore 中需要用户认证的密钥）
     * @param callback 认证结果回调，成功时返回已解封的 Cipher
     */
    fun authenticateWithCrypto(
        cipher: Cipher,
        title: String = "解锁隐私空间",
        subtitle: String = "请通过指纹或面部识别完成身份验证",
        callback: CryptoAuthCallback
    ) {
        // CryptoObject 认证仅支持 BIOMETRIC_STRONG，不支持 DEVICE_CREDENTIAL
        if (!isBiometricAvailable()) {
            Log.w(TAG, "生物认证不可用，CryptoObject 认证无法降级")
            callback.onAuthenticationError(
                BiometricPrompt.ERROR_NO_BIOMETRICS,
                "设备不支持生物认证，请先在系统设置中录入指纹或面部"
            )
            return
        }
        
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    // 从认证结果中获取已解封的 Cipher
                    val resultCipher = result.cryptoObject?.cipher
                    Log.d(TAG, "CryptoObject 认证成功，Cipher 已解封: ${resultCipher != null}")
                    callback.onAuthenticationSucceeded(resultCipher)
                }
                
                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    Log.w(TAG, "CryptoObject 认证失败（单次尝试）")
                    callback.onAuthenticationFailed()
                }
                
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    Log.e(TAG, "CryptoObject 认证错误: code=$errorCode, msg=$errString")
                    callback.onAuthenticationError(errorCode, errString)
                }
            }
        )
        
        // CryptoObject 模式：仅 BIOMETRIC_STRONG，需设置 NegativeButtonText
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("取消")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        
        val cryptoObject = BiometricPrompt.CryptoObject(cipher)
        biometricPrompt.authenticate(promptInfo, cryptoObject)
    }
    
    /**
     * 获取系统支持的最大认证失败次数建议
     */
    fun getMaxAuthFailedAttempts(): Int = 5
    
    /**
     * 获取认证失败后的建议锁定时间
     */
    fun getLockoutDurationMillis(): Long = 30 * 60 * 1000L // 30分钟
}
