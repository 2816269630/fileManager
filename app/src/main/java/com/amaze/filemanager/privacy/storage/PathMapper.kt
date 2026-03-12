package com.amaze.filemanager.privacy.storage

import android.util.Log
import com.amaze.filemanager.privacy.core.PrivacyFile
import java.security.MessageDigest

/**
 * 隐私容器路径映射管理器
 * 维护原始文件路径与加密容器路径之间的映射关系
 * 确保用户的真实路径不被泄露
 */
class PathMapper {
    
    companion object {
        private const val TAG = "PathMapper"
    }
    
    /**
     * 生成加密路径
     * 将原始文件路径转换为不可读的加密形式
     */
    fun generateEncryptedPath(
        originalPath: String,
        containerId: String
    ): String {
        // 使用SHA-256 hash生成文件名，保证唯一性和不可逆性
        val hash = sha256(originalPath)
        
        // 从原始路径获取文件扩展名，便于加密文件的还原
        val extension = originalPath.substringAfterLast(".", "")
        
        // 组织加密路径：容器ID/哈希值.ext
        return if (extension.isNotEmpty()) {
            "$containerId/${hash}.${extension}"
        } else {
            "$containerId/$hash"
        }
    }
    
    /**
     * SHA-256 哈希计算
     */
    private fun sha256(input: String): String {
        val bytes = input.toByteArray()
        val digest = MessageDigest.getInstance("SHA-256")
        val hashedBytes = digest.digest(bytes)
        return hashedBytes.fold("") { str, it -> str + "%02x".format(it) }
    }
    
    /**
     * 验证路径是否为隐私容器路径
     */
    fun isPrivacyPath(path: String, containerRootPath: String): Boolean {
        return path.startsWith(containerRootPath)
    }
    
    /**
     * 从加密路径中提取文件扩展名
     */
    fun extractExtensionFromEncryptedPath(encryptedPath: String): String {
        return encryptedPath.substringAfterLast(".", "")
    }
    
    /**
     * 获取安全的脱敏路径（用于日志和显示）
     */
    fun getObfuscatedPath(originalPath: String, privacyFile: PrivacyFile?): String {
        return "privacy://file_${sha256(originalPath).take(8)}"
    }
    
    /**
     * 规范化路径
     */
    fun normalizePath(path: String): String {
        return path.replace("\\", "/").trimEnd('/')
    }
    
    /**
     * 验证路径安全性（防止目录遍历攻击）
     */
    fun isPathSafe(path: String, containerRoot: String): Boolean {
        val normalizedPath = normalizePath(path)
        val normalizedRoot = normalizePath(containerRoot)
        
        // 确保路径在容器根目录内
        val canonical = try {
            java.io.File(normalizedPath).canonicalPath
        } catch (e: Exception) {
            Log.w(TAG, "无法获取规范路径: $normalizedPath", e)
            return false
        }
        
        val canonicalRoot = try {
            java.io.File(normalizedRoot).canonicalPath
        } catch (e: Exception) {
            Log.w(TAG, "无法获取规范根路径: $normalizedRoot", e)
            return false
        }
        
        return canonical.startsWith(canonicalRoot)
    }
}
