package com.amaze.filemanager.privacy.core

import androidx.room.Entity
import androidx.room.PrimaryKey
import java.io.File

/**
 * 隐私容器数据模型
 * 表示系统中的隐私空间配置与状态
 */
@Entity(tableName = "privacy_containers")
data class PrivacyContainer(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    
    // 容器唯一标识
    val containerId: String,
    
    // 容器名称
    val name: String,
    
    // 容器本地存储路径（应用私有目录下）
    val containerPath: String,
    
    // 主密钥别名（在 Android Keystore 中注册）
    val masterKeyAlias: String,
    
    // 容器状态：ACTIVE, LOCKED, INACTIVE
    val status: String,
    
    // 容器创建时间戳
    val createdAt: Long,
    
    // 容器最后修改时间戳
    val modifiedAt: Long,
    
    // 容器内文件总数
    val fileCount: Int = 0,
    
    // 容器总大小（字节）
    val totalSize: Long = 0L,
    
    // 容器是否启用了暴力破解防护
    val bruteForceProtectionEnabled: Boolean = true,
    
    // 连续认证失败次数
    val failedAuthAttempts: Int = 0,
    
    // 认证失败锁定时间戳
    val lockedUntil: Long = 0L,
    
    // 容器加密策略版本
    val encryptionVersion: Int = 1
) {
    companion object {
        const val STATUS_ACTIVE = "ACTIVE"
        const val STATUS_LOCKED = "LOCKED"
        const val STATUS_INACTIVE = "INACTIVE"
        
        fun createDefault(
            name: String = "Privacy Space",
            containerPath: String,
            masterKeyAlias: String
        ): PrivacyContainer {
            val now = System.currentTimeMillis()
            return PrivacyContainer(
                containerId = "container_${System.nanoTime()}",
                name = name,
                containerPath = containerPath,
                masterKeyAlias = masterKeyAlias,
                status = STATUS_LOCKED,
                createdAt = now,
                modifiedAt = now
            )
        }
    }
    
    fun isLocked(): Boolean = status == STATUS_LOCKED
    fun isActive(): Boolean = status == STATUS_ACTIVE
    fun isLockedByBruteForce(): Boolean = lockedUntil > System.currentTimeMillis()
}

/**
 * 隐私容器文件元数据
 * 记录隐私容器内每个文件的加密相关信息
 */
@Entity(tableName = "privacy_files")
data class PrivacyFile(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    
    // 所属容器ID
    val containerId: Long,
    
    // 文件原始路径（未加密存储，仅用于识别，应加密存储于数据库）
    val originalPath: String,
    
    // 文件在容器中的加密路径
    val encryptedPath: String,
    
    // 文件的MIME类型
    val mimeType: String,
    
    // 文件原始大小（字节）
    val originalSize: Long,
    
    // 文件加密后大小
    val encryptedSize: Long,
    
    // 文件类型的敏感级别：S1、S2、S3
    val sensitivityLevel: String,
    
    // 应用的加密策略ID（全文加密、头部加密等）
    val encryptionPolicyId: String,
    
    // AES 加密初始化向量（IV）
    val encryptionIv: String,
    
    // 文件哈希（用于校验与去重）
    val hash: String = "",
    
    // 文件上传/加密时间戳
    val uploadedAt: Long,
    
    // 文件最后访问时间戳
    val lastAccessedAt: Long,
    
    // 文件修改时间戳
    val modifiedAt: Long,
    
    // 文件是否已删除（逻辑删除）
    val isDeleted: Boolean = false
) {
    companion object {
        // 敏感级别定义
        const val SENSITIVITY_S1 = "S1"  // 低敏感
        const val SENSITIVITY_S2 = "S2"  // 中敏感
        const val SENSITIVITY_S3 = "S3"  // 高敏感
        
        // 加密策略ID
        const val POLICY_FULL_ENCRYPT = "full_aes256"     // 全文件加密
        const val POLICY_HEADER_ENCRYPT = "header_aes256" // 仅加密头部
        const val POLICY_BLOCK_ENCRYPT = "block_aes256"   // 分块加密
    }
}

/**
 * 隐私空间访问会话
 * 管理认证后的会话状态与时间窗口
 */
@Entity(tableName = "privacy_sessions")
data class PrivacySession(
    @PrimaryKey
    val sessionId: String,
    
    // 所属容器ID
    val containerId: Long,
    
    // 会话创建时间戳
    val createdAt: Long,
    
    // 会话过期时间戳
    val expiresAt: Long,
    
    // 认证方式：BIOMETRIC、PASSWORD、DEVICE_CREDENTIAL
    val authMethod: String,
    
    // 是否仍然有效
    val isValid: Boolean = true
) {
    companion object {
        const val AUTH_METHOD_BIOMETRIC = "BIOMETRIC"
        const val AUTH_METHOD_PASSWORD = "PASSWORD"
        const val AUTH_METHOD_DEVICE_CREDENTIAL = "DEVICE_CREDENTIAL"
        
        const val SESSION_VALIDITY_MILLIS = 30 * 60 * 1000L // 30分钟
    }
    
    fun isExpired(): Boolean = System.currentTimeMillis() > expiresAt
    
    fun isSessionValid(): Boolean = isValid && !isExpired()
}
