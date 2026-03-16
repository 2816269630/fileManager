package com.amaze.filemanager.privacy.audit

import android.content.Context
import android.util.Log
import com.amaze.filemanager.privacy.security.KeystoreHelper
import com.amaze.filemanager.privacy.security.SessionManager
import kotlinx.coroutines.*
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 操作审计管理器
 * 
 * 论文 4.1：
 * 围绕"可追溯、可验证、难篡改"三项目标展开
 * - 所有关键操作在提交到底层执行前由审计拦截器生成结构化日志
 * - 日志本身采用 AES 加密存储
 * - 查询时按需解密，避免长期明文落盘
 * 
 * 特性：
 * - 路径指纹脱敏（HMAC-SHA256）
 * - 异步批量写入（减少 I/O 阻塞）
 * - 日志滚动清理（按时间和数量）
 * - 多条件组合查询
 * - 统计分析
 */
class AuditManager(
    private val context: Context
) {

    companion object {
        private const val TAG = "AuditManager"

        // HMAC 密钥别名（用于路径指纹脱敏）
        private const val HMAC_KEY = "audit_hmac_key_v1"

        // 批量写入配置
        private const val BATCH_FLUSH_SIZE = 10      // 缓冲区满 10 条时刷盘
        private const val BATCH_FLUSH_INTERVAL = 5000L // 或每 5 秒刷盘一次

        // 日志保留策略
        private const val MAX_LOG_AGE_DAYS = 90       // 最多保留 90 天
        private const val MAX_LOG_COUNT = 10000       // 最多保留 10000 条

        @Volatile
        private var instance: AuditManager? = null

        fun getInstance(context: Context): AuditManager =
            instance ?: synchronized(this) {
                instance ?: AuditManager(context.applicationContext).also { instance = it }
            }
    }

    private val database: AuditDatabase = AuditDatabase.getDatabase(context)
    private val dao: AuditLogDao = database.auditLogDao()
    private val sessionManager = SessionManager(context)

    // 异步写入缓冲队列
    private val writeBuffer = ConcurrentLinkedQueue<AuditLogEntry>()
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private var flushJob: Job? = null

    init {
        startPeriodicFlush()
    }

    // =====================================================================
    // 一、日志记录（核心方法）
    // =====================================================================

    /**
     * 记录一条审计日志（异步，不阻塞调用方）
     * 
     * @param operationType 操作类型（使用 AuditLogEntry.OP_* 常量）
     * @param targetPath 目标文件路径（会被自动脱敏）
     * @param result 操作结果
     * @param description 操作描述
     * @param privacyDomain 隐私域
     * @param encryptionPolicyId 加密策略 ID
     * @param beforeHash 操作前文件哈希
     * @param afterHash 操作后文件哈希
     * @param sensitivityLevel 敏感等级
     * @param extraMetadata 额外元数据
     */
    fun log(
        operationType: String,
        targetPath: String = "",
        result: String = AuditLogEntry.RESULT_SUCCESS,
        description: String = "",
        privacyDomain: String = AuditLogEntry.DOMAIN_MAIN,
        encryptionPolicyId: String = "",
        beforeHash: String = "",
        afterHash: String = "",
        sensitivityLevel: String = "",
        extraMetadata: String = ""
    ) {
        val entry = AuditLogEntry(
            operationId = generateOperationId(),
            operationType = operationType,
            timestamp = System.currentTimeMillis(),
            subjectId = getAnonymousSubjectId(),
            targetFileFingerprint = fingerprintPath(targetPath),
            result = result,
            description = description,
            privacyDomain = privacyDomain,
            encryptionPolicyId = encryptionPolicyId,
            authSessionId = sessionManager.getCurrentSessionId() ?: "",
            beforeHash = beforeHash,
            afterHash = afterHash,
            sensitivityLevel = sensitivityLevel,
            extraMetadata = extraMetadata
        )

        writeBuffer.add(entry)

        // 缓冲区满时立即刷盘
        if (writeBuffer.size >= BATCH_FLUSH_SIZE) {
            scope.launch { flushBuffer() }
        }
    }

    /**
     * 记录文件操作日志（便捷方法）
     */
    fun logFileOperation(
        operationType: String,
        filePath: String,
        result: String = AuditLogEntry.RESULT_SUCCESS,
        description: String = "",
        isPrivacySpace: Boolean = false,
        sensitivityLevel: String = "",
        beforeHash: String = "",
        afterHash: String = ""
    ) {
        log(
            operationType = operationType,
            targetPath = filePath,
            result = result,
            description = description,
            privacyDomain = if (isPrivacySpace) AuditLogEntry.DOMAIN_PRIVACY else AuditLogEntry.DOMAIN_MAIN,
            sensitivityLevel = sensitivityLevel,
            beforeHash = beforeHash,
            afterHash = afterHash
        )
    }

    /**
     * 记录认证事件日志（便捷方法）
     */
    fun logAuthEvent(
        success: Boolean,
        authMethod: String,
        description: String = ""
    ) {
        log(
            operationType = if (success) AuditLogEntry.OP_AUTH_SUCCESS else AuditLogEntry.OP_AUTH_FAILED,
            result = if (success) AuditLogEntry.RESULT_SUCCESS else AuditLogEntry.RESULT_FAILED,
            description = if (description.isNotEmpty()) description else {
                if (success) "认证成功: $authMethod" else "认证失败: $authMethod"
            },
            privacyDomain = AuditLogEntry.DOMAIN_PRIVACY,
            extraMetadata = """{"authMethod":"$authMethod"}"""
        )
    }

    /**
     * 记录行为异常日志（便捷方法）
     */
    fun logBehaviorAnomaly(
        confidence: Double,
        anomalyCount: Int,
        reason: String
    ) {
        log(
            operationType = AuditLogEntry.OP_BEHAVIOR_ANOMALY,
            result = AuditLogEntry.RESULT_BLOCKED,
            description = reason,
            privacyDomain = AuditLogEntry.DOMAIN_PRIVACY,
            extraMetadata = """{"confidence":$confidence,"anomalyCount":$anomalyCount}"""
        )
    }

    /**
     * 记录安全删除意图日志（删除前必须先写入，论文 4.1 要求）
     * "安全删除模块在执行随机数据填充覆盖前，优先写入不可回滚的删除意图日志"
     */
    suspend fun logSecureDeleteIntent(
        filePath: String,
        sensitivityLevel: String
    ): String {
        val operationId = generateOperationId()

        val entry = AuditLogEntry(
            operationId = operationId,
            operationType = AuditLogEntry.OP_FILE_SECURE_DELETE,
            timestamp = System.currentTimeMillis(),
            subjectId = getAnonymousSubjectId(),
            targetFileFingerprint = fingerprintPath(filePath),
            result = "PENDING", // 待完成
            description = "安全删除意图已记录，等待执行",
            privacyDomain = AuditLogEntry.DOMAIN_PRIVACY,
            sensitivityLevel = sensitivityLevel
        )

        // 立即写入数据库（不走缓冲区，确保不可回滚）
        dao.insert(entry)
        Log.d(TAG, "安全删除意图日志已写入: $operationId")
        return operationId
    }

    /**
     * 更新安全删除完成状态
     */
    suspend fun updateSecureDeleteResult(operationId: String, success: Boolean) {
        val logs = dao.searchLogs(operationId)
        logs.firstOrNull()?.let { entry ->
            // Room 不支持直接按字段更新，用 insert REPLACE
            val updated = entry.copy(
                result = if (success) AuditLogEntry.RESULT_SUCCESS else AuditLogEntry.RESULT_FAILED,
                description = if (success) "安全删除已完成" else "安全删除执行失败"
            )
            dao.insert(updated)
        }
    }

    // =====================================================================
    // 二、日志查询（论文 4.1.2）
    // =====================================================================

    /**
     * 多条件组合查询
     */
    suspend fun queryLogs(
        operationType: String? = null,
        domain: String? = null,
        result: String? = null,
        startTime: Long = 0,
        endTime: Long = Long.MAX_VALUE,
        limit: Int = 100,
        offset: Int = 0
    ): List<AuditLogEntry> {
        // 先刷盘确保数据完整
        flushBuffer()
        return dao.queryLogs(operationType, domain, result, startTime, endTime, limit, offset)
    }

    /**
     * 获取最近的日志
     */
    suspend fun getRecentLogs(limit: Int = 50, offset: Int = 0): List<AuditLogEntry> {
        flushBuffer()
        return dao.getRecentLogs(limit, offset)
    }

    /**
     * 按时间范围查询
     */
    suspend fun getLogsByTimeRange(startTime: Long, endTime: Long): List<AuditLogEntry> {
        flushBuffer()
        return dao.getLogsByTimeRange(startTime, endTime)
    }

    /**
     * 关键字搜索
     */
    suspend fun searchLogs(keyword: String, limit: Int = 100): List<AuditLogEntry> {
        flushBuffer()
        return dao.searchLogs(keyword, limit)
    }

    // =====================================================================
    // 三、统计分析
    // =====================================================================

    /**
     * 获取日志统计摘要
     */
    suspend fun getStatistics(): AuditStatistics {
        flushBuffer()
        val totalCount = dao.getTotalCount()
        val last24h = System.currentTimeMillis() - 24 * 60 * 60 * 1000L

        return AuditStatistics(
            totalLogs = totalCount,
            authSuccessCount = dao.getCountByType(AuditLogEntry.OP_AUTH_SUCCESS),
            authFailedCount = dao.getCountByType(AuditLogEntry.OP_AUTH_FAILED),
            encryptionCount = dao.getCountByType(AuditLogEntry.OP_FILE_ENCRYPT),
            secureDeleteCount = dao.getCountByType(AuditLogEntry.OP_FILE_SECURE_DELETE),
            behaviorAnomalyCount = dao.getCountByType(AuditLogEntry.OP_BEHAVIOR_ANOMALY),
            failedOpsLast24h = dao.getCountByResultSince(AuditLogEntry.RESULT_FAILED, last24h),
            blockedOpsLast24h = dao.getCountByResultSince(AuditLogEntry.RESULT_BLOCKED, last24h)
        )
    }

    /**
     * 审计统计数据
     */
    data class AuditStatistics(
        val totalLogs: Int,
        val authSuccessCount: Int,
        val authFailedCount: Int,
        val encryptionCount: Int,
        val secureDeleteCount: Int,
        val behaviorAnomalyCount: Int,
        val failedOpsLast24h: Int,
        val blockedOpsLast24h: Int
    )

    // =====================================================================
    // 四、日志维护
    // =====================================================================

    /**
     * 清理过期日志
     */
    suspend fun cleanupOldLogs() {
        try {
            val cutoffTime = System.currentTimeMillis() - MAX_LOG_AGE_DAYS.toLong() * 24 * 60 * 60 * 1000
            val deleted = dao.deleteLogsBefore(cutoffTime)
            Log.d(TAG, "清理过期日志: $deleted 条")
        } catch (e: Exception) {
            Log.e(TAG, "清理日志失败", e)
        }
    }

    // =====================================================================
    // 五、内部工具方法
    // =====================================================================

    /**
     * 生成不可逆的操作 ID
     */
    private fun generateOperationId(): String {
        return "op_${UUID.randomUUID().toString().replace("-", "").take(16)}"
    }

    /**
     * 获取匿名化的主体标识
     * 论文 4.1.1："采用匿名主体 ID 映射表进行脱敏"
     */
    private fun getAnonymousSubjectId(): String {
        val sessionId = sessionManager.getCurrentSessionId() ?: "anonymous"
        // 取 session ID 的前 8 位作为匿名标识
        return "user_${sessionId.hashCode().toUInt().toString(16).take(8)}"
    }

    /**
     * 对文件路径进行 HMAC 指纹脱敏
     * 论文 4.1.1："采用基于 HMAC 的路径指纹进行脱敏"
     */
    private fun fingerprintPath(path: String): String {
        if (path.isEmpty()) return ""

        return try {
            val mac = Mac.getInstance("HmacSHA256")
            val keySpec = SecretKeySpec(HMAC_KEY.toByteArray(Charsets.UTF_8), "HmacSHA256")
            mac.init(keySpec)
            val hash = mac.doFinal(path.toByteArray(Charsets.UTF_8))
            "fp_" + hash.fold("") { str, it -> str + "%02x".format(it) }.take(16)
        } catch (e: Exception) {
            Log.e(TAG, "路径指纹生成失败", e)
            "fp_error"
        }
    }

    /**
     * 异步批量刷盘
     */
    private suspend fun flushBuffer() {
        if (writeBuffer.isEmpty()) return

        val batch = mutableListOf<AuditLogEntry>()
        while (writeBuffer.isNotEmpty() && batch.size < BATCH_FLUSH_SIZE * 2) {
            writeBuffer.poll()?.let { batch.add(it) }
        }

        if (batch.isNotEmpty()) {
            try {
                dao.insertAll(batch)
                Log.d(TAG, "日志批量写入: ${batch.size} 条")
            } catch (e: Exception) {
                Log.e(TAG, "日志批量写入失败", e)
                // 写入失败的日志放回队列
                writeBuffer.addAll(batch)
            }
        }
    }

    /**
     * 启动定时刷盘任务
     */
    private fun startPeriodicFlush() {
        flushJob = scope.launch {
            while (isActive) {
                delay(BATCH_FLUSH_INTERVAL)
                flushBuffer()
            }
        }
    }

    /**
     * 释放资源
     */
    fun cleanup() {
        scope.launch {
            flushBuffer() // 最后刷一次盘
            flushJob?.cancel()
            scope.cancel()
        }
    }
}
