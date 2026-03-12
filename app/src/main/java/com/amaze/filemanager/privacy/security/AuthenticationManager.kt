package com.amaze.filemanager.privacy.security

import android.util.Log
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import kotlin.math.min

/**
 * 生物认证管理器
 * 集成Android BiometricPrompt进行指纹/面部识别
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
     * 检查设备是否支持生物认证
     */
    fun isBiometricAvailable(): Boolean {
        val biometricManager = BiometricManager.from(activity)
        
        return when (biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.BIOMETRIC_WEAK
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
     * 启动生物认证流程
     */
    fun authenticate(
        title: String = "身份验证",
        subtitle: String = "请使用生物特征进行验证",
        description: String = "指纹或面部识别",
        callback: BiometricAuthCallback
    ) {
        // 检查是否支持生物认证
        if (!isBiometricAvailable()) {
            Log.w(TAG, "生物认证不可用，将降级为设备凭据")
            authenticateWithDeviceCredential(title, callback)
            return
        }
        
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    Log.d(TAG, "生物认证成功")
                    callback.onAuthenticationSucceeded()
                }
                
                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    Log.w(TAG, "生物认证失败")
                    callback.onAuthenticationFailed()
                }
                
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    Log.e(TAG, "生物认证错误: code=$errorCode, msg=$errString")
                    
                    // 某些错误需要降级处理
                    handleBiometricError(errorCode, errString, title, callback)
                }
            }
        )
        
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setDescription(description)
            .setNegativeButtonText("取消")
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()
        
        biometricPrompt.authenticate(promptInfo)
    }
    
    /**
     * 仅使用设备凭据进行认证
     */
    private fun authenticateWithDeviceCredential(
        title: String,
        callback: BiometricAuthCallback
    ) {
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    Log.d(TAG, "设备凭据認證成功")
                    callback.onAuthenticationSucceeded()
                }
                
                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    Log.w(TAG, "设备凭据認證失败")
                    callback.onAuthenticationFailed()
                }
                
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    Log.e(TAG, "设备凭据認证错误: $errString")
                    callback.onAuthenticationError(errorCode, errString)
                }
            }
        )
        
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setDescription("使用设备凭据（PIN、图案或密码）进行身份验证")
            .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
        
        biometricPrompt.authenticate(promptInfo)
    }
    
    /**
     * 处理生物认证特定错误
     */
    private fun handleBiometricError(
        errorCode: Int,
        errString: CharSequence,
        title: String,
        callback: BiometricAuthCallback
    ) {
        when (errorCode) {
            BiometricPrompt.ERROR_NO_DEVICE_CREDENTIAL,
            BiometricPrompt.ERROR_NO_BIOMETRICS -> {
                // 无法使用生物认证，降级为设备凭据
                Log.w(TAG, "无生物特征，降级为设备凭据")
                authenticateWithDeviceCredential(title, callback)
            }
            BiometricPrompt.ERROR_NEGATIVE_BUTTON -> {
                // 用户点击了取消按钮
                Log.d(TAG, "用户取消了认证")
                callback.onAuthenticationFailed()
            }
            BiometricPrompt.ERROR_USER_CANCELED -> {
                // 用户取消了认证
                Log.d(TAG, "用户取消了认证")
                callback.onAuthenticationFailed()
            }
            else -> {
                callback.onAuthenticationError(errorCode, errString)
            }
        }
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
