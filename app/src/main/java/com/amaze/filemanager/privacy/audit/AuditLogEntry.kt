package com.amaze.filemanager.privacy.audit

import androidx.room.*

/**
 * 操作审计日志数据模型
 * 
 * 论文 4.1.1：
 * "核心元数据 + 安全属性扩展"的分层模式
 * 日志中不直接存储明文文件路径，采用 HMAC 路径指纹进行脱敏
 */
@Entity(
    tableName = "audit_logs",
    indices = [
        Index("operationType"),
        Index("timestamp"),
        Index("privacyDomain")
    ]
)
data class AuditLogEntry(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,

    // ===== 核心元数据 =====

    // 操作唯一 ID（不可逆，用于关联追踪）
    val operationId: String,

    // 操作类型
    val operationType: String,

    // 时间戳
    val timestamp: Long,

    // 操作发起主体标识（匿名化）
    val subjectId: String,

    // 目标文件标识（脱敏路径指纹，非明文路径）
    val targetFileFingerprint: String,

    // 操作结果：SUCCESS, FAILED, BLOCKED
    val result: String,

    // 操作描述（简要可读信息）
    val description: String,

    // ===== 安全属性扩展 =====

    // 隐私域标识：MAIN_SPACE, PRIVACY_SPACE, CROSS_SPACE
    val privacyDomain: String,

    // 加密策略标识（如有）
    val encryptionPolicyId: String = "",

    // 认证会话 ID（如有）
    val authSessionId: String = "",

    // 操作前文件哈希摘要
    val beforeHash: String = "",

    // 操作后文件哈希摘要
    val afterHash: String = "",

    // 敏感等级
    val sensitivityLevel: String = "",

    // 额外元数据（JSON 格式，用于扩展）
    val extraMetadata: String = ""
) {
    companion object {
        // 操作类型常量
        const val OP_FILE_COPY = "FILE_COPY"
        const val OP_FILE_MOVE = "FILE_MOVE"
        const val OP_FILE_RENAME = "FILE_RENAME"
        const val OP_FILE_DELETE = "FILE_DELETE"
        const val OP_FILE_SECURE_DELETE = "FILE_SECURE_DELETE"
        const val OP_FILE_ENCRYPT = "FILE_ENCRYPT"
        const val OP_FILE_DECRYPT = "FILE_DECRYPT"
        const val OP_MOVE_TO_PRIVACY = "MOVE_TO_PRIVACY"
        const val OP_MOVE_FROM_PRIVACY = "MOVE_FROM_PRIVACY"
        const val OP_PREVIEW_DECRYPT = "PREVIEW_DECRYPT"
        const val OP_AUTH_SUCCESS = "AUTH_SUCCESS"
        const val OP_AUTH_FAILED = "AUTH_FAILED"
        const val OP_AUTH_LOCKOUT = "AUTH_LOCKOUT"
        const val OP_BEHAVIOR_ANOMALY = "BEHAVIOR_ANOMALY"
        const val OP_PRIVACY_UNLOCK = "PRIVACY_UNLOCK"
        const val OP_PRIVACY_LOCK = "PRIVACY_LOCK"
        const val OP_SESSION_CREATE = "SESSION_CREATE"
        const val OP_SESSION_EXPIRE = "SESSION_EXPIRE"
        const val OP_LOG_EXPORT = "LOG_EXPORT"

        // 操作结果
        const val RESULT_SUCCESS = "SUCCESS"
        const val RESULT_FAILED = "FAILED"
        const val RESULT_BLOCKED = "BLOCKED"

        // 隐私域
        const val DOMAIN_MAIN = "MAIN_SPACE"
        const val DOMAIN_PRIVACY = "PRIVACY_SPACE"
        const val DOMAIN_CROSS = "CROSS_SPACE"
    }
}

/**
 * 审计日志 DAO
 */
@Dao
interface AuditLogDao {

    @Insert
    suspend fun insert(entry: AuditLogEntry): Long

    @Insert
    suspend fun insertAll(entries: List<AuditLogEntry>)

    @Query("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT :limit OFFSET :offset")
    suspend fun getRecentLogs(limit: Int, offset: Int = 0): List<AuditLogEntry>

    @Query("SELECT * FROM audit_logs WHERE timestamp BETWEEN :startTime AND :endTime ORDER BY timestamp DESC")
    suspend fun getLogsByTimeRange(startTime: Long, endTime: Long): List<AuditLogEntry>

    @Query("SELECT * FROM audit_logs WHERE operationType = :type ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getLogsByType(type: String, limit: Int = 100): List<AuditLogEntry>

    @Query("SELECT * FROM audit_logs WHERE privacyDomain = :domain ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getLogsByDomain(domain: String, limit: Int = 100): List<AuditLogEntry>

    @Query("SELECT * FROM audit_logs WHERE result = :result ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getLogsByResult(result: String, limit: Int = 100): List<AuditLogEntry>

    @Query("SELECT * FROM audit_logs WHERE description LIKE '%' || :keyword || '%' ORDER BY timestamp DESC LIMIT :limit")
    suspend fun searchLogs(keyword: String, limit: Int = 100): List<AuditLogEntry>

    @Query("""
        SELECT * FROM audit_logs 
        WHERE (:type IS NULL OR operationType = :type)
        AND (:domain IS NULL OR privacyDomain = :domain)
        AND (:result IS NULL OR result = :result)
        AND timestamp BETWEEN :startTime AND :endTime
        ORDER BY timestamp DESC 
        LIMIT :limit OFFSET :offset
    """)
    suspend fun queryLogs(
        type: String? = null,
        domain: String? = null,
        result: String? = null,
        startTime: Long = 0,
        endTime: Long = Long.MAX_VALUE,
        limit: Int = 100,
        offset: Int = 0
    ): List<AuditLogEntry>

    @Query("SELECT COUNT(*) FROM audit_logs")
    suspend fun getTotalCount(): Int

    @Query("SELECT COUNT(*) FROM audit_logs WHERE operationType = :type")
    suspend fun getCountByType(type: String): Int

    @Query("SELECT COUNT(*) FROM audit_logs WHERE result = :result AND timestamp > :sinceTime")
    suspend fun getCountByResultSince(result: String, sinceTime: Long): Int

    @Query("DELETE FROM audit_logs WHERE timestamp < :beforeTime")
    suspend fun deleteLogsBefore(beforeTime: Long): Int

    @Query("DELETE FROM audit_logs")
    suspend fun deleteAll()
}
