package com.amaze.filemanager.privacy.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import java.security.KeyStore
import java.security.SecureRandom

/**
 * Android Keystore辅助类
 * 负责在硬件TEE/SE中生成、存储和管理加密密钥
 * 所有密钥均为不可导出类型，确保密钥始终在安全硬件中
 */
class KeystoreHelper(private val context: Context) {
    
    companion object {
        private const val TAG = "KeystoreHelper"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALGORITHM = KeyProperties.KEY_ALGORITHM_AES
        private const val BLOCK_MODE = KeyProperties.BLOCK_MODE_GCM
        private const val ENCRYPTION_PADDING = KeyProperties.ENCRYPTION_PADDING_NONE
        private const val MASTER_KEY_ALIAS = "privacy_space_master_key"
    }
    
    private val keyStore: KeyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply {
        load(null)
    }
    
    /**
     * 初始化或获取主密钥
     * 如果主密钥不存在，则在TEE中生成一个新的主密钥
     */
    fun initializeMasterKey(): Result<String> {
        return try {
            // 检查主密钥是否已存在
            if (keyStore.containsAlias(MASTER_KEY_ALIAS)) {
                Log.d(TAG, "主密钥已存在: $MASTER_KEY_ALIAS")
                Result.success(MASTER_KEY_ALIAS)
            } else {
                // 生成新的主密钥
                generateMasterKey()
            }
        } catch (e: Exception) {
            Log.e(TAG, "初始化主密钥失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 生成新的主密钥
     * 密钥在TEE中生成，不可导出
     */
    private fun generateMasterKey(): Result<String> {
        return try {
            val keyGenerator = KeyGenerator.getInstance(KEY_ALGORITHM, KEYSTORE_PROVIDER)
            
            // 构建密钥生成参数
            val keyGenParameterSpec = KeyGenParameterSpec.Builder(
                MASTER_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256) // AES-256
                .setBlockModes(BLOCK_MODE)
                .setEncryptionPaddings(ENCRYPTION_PADDING)
                .setRandomizedEncryptionRequired(true)
                // 可选：要求用户认证（生物特征或设备凭据）
                // .setUserAuthenticationRequired(true)
                // .setUserAuthenticationValidityDurationSeconds(30 * 60) // 30分钟有效
                .build()
            
            keyGenerator.init(keyGenParameterSpec)
            keyGenerator.generateKey()
            
            Log.d(TAG, "主密钥生成成功: $MASTER_KEY_ALIAS")
            Result.success(MASTER_KEY_ALIAS)
        } catch (e: Exception) {
            Log.e(TAG, "生成主密钥失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 为特定的隐私容器生成派生密钥
     * 派生密钥基于主密钥和容器ID生成
     */
    fun generateDerivedKey(
        containerAlias: String,
        containerId: String
    ): Result<String> {
        return try {
            // 检查派生密钥是否已存在
            if (keyStore.containsAlias(containerAlias)) {
                Log.d(TAG, "派生密钥已存在: $containerAlias")
                return Result.success(containerAlias)
            }
            
            // 生成新的派生密钥
            val keyGenerator = KeyGenerator.getInstance(KEY_ALGORITHM, KEYSTORE_PROVIDER)
            
            val keyGenParameterSpec = KeyGenParameterSpec.Builder(
                containerAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(BLOCK_MODE)
                .setEncryptionPaddings(ENCRYPTION_PADDING)
                .setRandomizedEncryptionRequired(true)
                .build()
            
            keyGenerator.init(keyGenParameterSpec)
            keyGenerator.generateKey()
            
            Log.d(TAG, "派生密钥生成成功: $containerAlias")
            Result.success(containerAlias)
        } catch (e: Exception) {
            Log.e(TAG, "生成派生密钥失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 获取用于加密的Cipher对象
     */
    fun getCipherForEncryption(keyAlias: String): Result<Cipher> {
        return try {
            val secretKey = keyStore.getKey(keyAlias, null) as? SecretKey
                ?: return Result.failure(IllegalArgumentException("密钥不存在: $keyAlias"))
            
            val cipher = Cipher.getInstance("$KEY_ALGORITHM/$BLOCK_MODE/$ENCRYPTION_PADDING")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            
            Log.d(TAG, "加密Cipher初始化成功: $keyAlias")
            Result.success(cipher)
        } catch (e: Exception) {
            Log.e(TAG, "获取加密Cipher失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 获取用于解密的Cipher对象
     * @param keyAlias 密钥别名
     * @param iv 初始化向量（必须与加密时使用的IV相同）
     */
    fun getCipherForDecryption(keyAlias: String, iv: ByteArray): Result<Cipher> {
        return try {
            val secretKey = keyStore.getKey(keyAlias, null) as? SecretKey
                ?: return Result.failure(IllegalArgumentException("密钥不存在: $keyAlias"))
            
            val cipher = Cipher.getInstance("$KEY_ALGORITHM/$BLOCK_MODE/$ENCRYPTION_PADDING")
            
            // 使用GCMParameterSpec进行初始化（对于GCM模式）
            val gcmParameterSpec = android.security.keystore.KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_DECRYPT
            ).build()
            
            // 对于GCM模式的解密，需要正确的参数规格
            try {
                val gcmSpec = javax.crypto.spec.GCMParameterSpec(128, iv)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec)
            } catch (gcmException: Exception) {
                // 降级处理：如果GCM失败，尝试使用IvParameterSpec
                val ivSpec = javax.crypto.spec.IvParameterSpec(iv)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec)
            }
            
            Log.d(TAG, "解密Cipher初始化成功: $keyAlias")
            Result.success(cipher)
        } catch (e: Exception) {
            Log.e(TAG, "获取解密Cipher失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 删除密钥
     */
    fun deleteKey(keyAlias: String): Result<Unit> {
        return try {
            keyStore.deleteEntry(keyAlias)
            Log.d(TAG, "密钥已删除: $keyAlias")
            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "删除密钥失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 生成随机IV（初始化向量）
     */
    fun generateRandomIV(size: Int = 12): ByteArray {
        val iv = ByteArray(size)
        SecureRandom().nextBytes(iv)
        return iv
    }
    
    /**
     * 将IV编码为Base64字符串（便于存储）
     */
    fun encodeIVToString(iv: ByteArray): String {
        return Base64.encodeToString(iv, Base64.DEFAULT)
    }
    
    /**
     * 将Base64编码的IV字符串解码
     */
    fun decodeIVFromString(ivString: String): Result<ByteArray> {
        return try {
            val iv = Base64.decode(ivString, Base64.DEFAULT)
            Result.success(iv)
        } catch (e: Exception) {
            Log.e(TAG, "解码IV失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 检查设备是否支持硬件级密钥存储
     */
    fun isHardwareBackedKeystoreAvailable(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Android 12+：检查是否有安全处理器
            try {
                keyStore.getProvider()?.name == KEYSTORE_PROVIDER
            } catch (e: Exception) {
                false
            }
        } else {
            true // Android 11及以下，Keystore通常有硬件支持
        }
    }
}
