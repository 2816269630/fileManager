package com.amaze.filemanager.privacy.encryption

import android.util.Log
import com.amaze.filemanager.privacy.security.KeystoreHelper
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream
import java.io.InputStream
import java.io.OutputStream

/**
 * 简易加密管理类（基础框架）
 * 后续可基于文件类型实现差异化加密策略
 */
class EncryptionManager(
    private val keystoreHelper: KeystoreHelper
) {
    
    companion object {
        private const val TAG = "EncryptionManager"
    }
    
    /**
     * 加密输入流（用于文件读取时实时加密）
     */
    fun createEncryptionCipherStream(
        keyAlias: String,
        outputStream: OutputStream
    ): Result<CipherOutputStream> {
        return try {
            val cipher = keystoreHelper.getCipherForEncryption(keyAlias).getOrThrow()
            val cipherStream = CipherOutputStream(outputStream, cipher)
            Log.d(TAG, "加密流已创建: $keyAlias")
            Result.success(cipherStream)
        } catch (e: Exception) {
            Log.e(TAG, "创建加密流失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 解密输入流（用于文件读取时实时解密）
     */
    fun createDecryptionCipherStream(
        keyAlias: String,
        ivString: String,
        inputStream: InputStream
    ): Result<CipherInputStream> {
        return try {
            val iv = keystoreHelper.decodeIVFromString(ivString).getOrThrow()
            val cipher = keystoreHelper.getCipherForDecryption(keyAlias, iv).getOrThrow()
            val cipherStream = CipherInputStream(inputStream, cipher)
            Log.d(TAG, "解密流已创建: $keyAlias")
            Result.success(cipherStream)
        } catch (e: Exception) {
            Log.e(TAG, "创建解密流失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 获取加密初始化向量
     */
    fun getEncryptionIV(cipher: Cipher): Result<String> {
        return try {
            val iv = cipher.iv ?: return Result.failure(Exception("无法获取IV"))
            val ivString = keystoreHelper.encodeIVToString(iv)
            Result.success(ivString)
        } catch (e: Exception) {
            Log.e(TAG, "获取加密IV失败", e)
            Result.failure(e)
        }
    }
}
