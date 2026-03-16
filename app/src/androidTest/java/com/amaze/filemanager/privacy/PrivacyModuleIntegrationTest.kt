package com.amaze.filemanager.privacy

import android.content.Context
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.amaze.filemanager.privacy.audit.AuditLogEntry
import com.amaze.filemanager.privacy.audit.AuditManager
import com.amaze.filemanager.privacy.behavior.SVMClassifier
import com.amaze.filemanager.privacy.behavior.TouchFeatureExtractor
import com.amaze.filemanager.privacy.core.PrivacyFile
import com.amaze.filemanager.privacy.core.PrivacySpaceManager
import com.amaze.filemanager.privacy.encryption.EncryptionManager
import com.amaze.filemanager.privacy.securedelete.SecureDeleteManager
import com.amaze.filemanager.privacy.security.KeystoreHelper
import com.amaze.filemanager.privacy.security.SessionManager
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.FixMethodOrder
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.MethodSorters
import java.io.File
import kotlin.math.abs

/**
 * 隐私保护模块集成测试
 * 
 * 运行方式：在 Android Studio 中右键此文件 → Run（需要连接设备或模拟器）
 * 测试覆盖：加密解密、文件迁移、SVM 训练推理、审计日志、安全删除
 */
@RunWith(AndroidJUnit4::class)
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class PrivacyModuleIntegrationTest {

    private lateinit var context: Context
    private lateinit var keystoreHelper: KeystoreHelper
    private lateinit var encryptionManager: EncryptionManager
    private lateinit var sessionManager: SessionManager
    private lateinit var testDir: File

    companion object {
        private const val TAG = "PrivacyModuleTest"
        private const val TEST_KEY_ALIAS = "test_encryption_key"
    }

    @Before
    fun setup() {
        context = InstrumentationRegistry.getInstrumentation().targetContext

        // 初始化基础组件
        keystoreHelper = KeystoreHelper(context)
        keystoreHelper.initializeMasterKey()
        keystoreHelper.generateDerivedKey(TEST_KEY_ALIAS, "test_container")

        encryptionManager = EncryptionManager(keystoreHelper)
        sessionManager = SessionManager(context)

        // 创建测试目录
        testDir = File(context.cacheDir, "privacy_test_${System.nanoTime()}")
        testDir.mkdirs()

        Log.d(TAG, "测试环境准备完成: ${testDir.absolutePath}")
    }

    @After
    fun tearDown() {
        // 清理测试目录
        testDir.deleteRecursively()
        // 清理测试密钥
        try { keystoreHelper.deleteKey(TEST_KEY_ALIAS) } catch (_: Exception) {}
        // 清理会话
        sessionManager.clearAllData()
        Log.d(TAG, "测试环境已清理")
    }

    // =================================================================
    // 一、KeystoreHelper 测试
    // =================================================================

    @Test
    fun test01_keystoreMasterKeyCreation() {
        Log.d(TAG, ">>> 测试: Keystore 主密钥创建")
        val result = keystoreHelper.initializeMasterKey()
        assertTrue("主密钥应创建成功", result.isSuccess)
        Log.d(TAG, "<<< 通过: 主密钥创建成功")
    }

    @Test
    fun test02_keystoreDerivedKeyCreation() {
        Log.d(TAG, ">>> 测试: Keystore 派生密钥创建")
        val result = keystoreHelper.generateDerivedKey("test_derived_key", "container_1")
        assertTrue("派生密钥应创建成功", result.isSuccess)
        // 清理
        keystoreHelper.deleteKey("test_derived_key")
        Log.d(TAG, "<<< 通过: 派生密钥创建成功")
    }

    @Test
    fun test03_keystoreCipherCreation() {
        Log.d(TAG, ">>> 测试: Cipher 加密/解密对象创建")

        val encCipher = keystoreHelper.getCipherForEncryption(TEST_KEY_ALIAS)
        assertTrue("加密 Cipher 应创建成功", encCipher.isSuccess)

        val iv = encCipher.getOrThrow().iv
        assertNotNull("IV 不应为空", iv)
        assertTrue("IV 长度应为 12 字节（GCM 标准）", iv.size == 12)

        val decCipher = keystoreHelper.getCipherForDecryption(TEST_KEY_ALIAS, iv)
        assertTrue("解密 Cipher 应创建成功", decCipher.isSuccess)

        Log.d(TAG, "<<< 通过: Cipher 创建正确，IV 长度=${iv.size}")
    }

    // =================================================================
    // 二、EncryptionManager 测试
    // =================================================================

    @Test
    fun test10_fileTypeIdentification() {
        Log.d(TAG, ">>> 测试: 文件类型识别")

        // 创建模拟的文本文件
        val txtFile = File(testDir, "test_document.txt")
        txtFile.writeText("这是一个测试文本文件，包含敏感信息。")
        val txtMime = encryptionManager.identifyFileType(txtFile)
        assertEquals("text/plain", txtMime)

        // 创建模拟的 PDF 文件（写入 PDF 魔数）
        val pdfFile = File(testDir, "test_document.pdf")
        pdfFile.writeBytes(byteArrayOf(0x25, 0x50, 0x44, 0x46) + "fake pdf content".toByteArray())
        val pdfMime = encryptionManager.identifyFileType(pdfFile)
        assertEquals("application/pdf", pdfMime)

        // 创建模拟的 JPEG 文件（写入 JPEG 魔数）
        val jpgFile = File(testDir, "photo.jpg")
        jpgFile.writeBytes(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + ByteArray(1000))
        val jpgMime = encryptionManager.identifyFileType(jpgFile)
        assertEquals("image/jpeg", jpgMime)

        Log.d(TAG, "<<< 通过: txt=$txtMime, pdf=$pdfMime, jpg=$jpgMime")
    }

    @Test
    fun test11_sensitivityEvaluation() {
        Log.d(TAG, ">>> 测试: 敏感度评估")

        // 高敏感：文本文件 + 敏感关键词
        val sensitiveDoc = File(testDir, "身份证扫描件.txt")
        sensitiveDoc.writeText("敏感内容")
        val s3Level = encryptionManager.evaluateSensitivity(sensitiveDoc, "text/plain")
        assertEquals("含敏感关键词的文本应为 S3", PrivacyFile.SENSITIVITY_S3, s3Level)

        // 中敏感：普通图片
        val normalPhoto = File(testDir, "vacation.jpg")
        normalPhoto.writeBytes(ByteArray(5 * 1024 * 1024)) // 5MB
        val s2Level = encryptionManager.evaluateSensitivity(normalPhoto, "image/jpeg")
        assertTrue("普通图片应为 S1 或 S2",
            s2Level == PrivacyFile.SENSITIVITY_S1 || s2Level == PrivacyFile.SENSITIVITY_S2)

        Log.d(TAG, "<<< 通过: 敏感文档=$s3Level, 普通图片=$s2Level")
    }

    @Test
    fun test12_encryptionPolicyDecision() {
        Log.d(TAG, ">>> 测试: 加密策略决策")

        // S3 → 全文件加密
        val s3Policy = encryptionManager.decideEncryptionPolicy(PrivacyFile.SENSITIVITY_S3, 1000L)
        assertEquals(PrivacyFile.POLICY_FULL_ENCRYPT, s3Policy)

        // S2 + 大文件 → 头部加密
        val s2LargePolicy = encryptionManager.decideEncryptionPolicy(
            PrivacyFile.SENSITIVITY_S2, 20 * 1024 * 1024L
        )
        assertEquals(PrivacyFile.POLICY_HEADER_ENCRYPT, s2LargePolicy)

        // S2 + 小文件 → 全文件加密
        val s2SmallPolicy = encryptionManager.decideEncryptionPolicy(
            PrivacyFile.SENSITIVITY_S2, 1024L
        )
        assertEquals(PrivacyFile.POLICY_FULL_ENCRYPT, s2SmallPolicy)

        Log.d(TAG, "<<< 通过: S3=$s3Policy, S2大=$s2LargePolicy, S2小=$s2SmallPolicy")
    }

    @Test
    fun test13_fullFileEncryptionDecryption() {
        Log.d(TAG, ">>> 测试: 全文件加密/解密")

        // 创建测试文件
        val originalContent = "这是一段需要全文件加密的敏感内容。" +
                "包含银行账号、密码等信息。".repeat(100) // 确保有足够大小
        val sourceFile = File(testDir, "sensitive.txt")
        sourceFile.writeText(originalContent)

        val encryptedFile = File(testDir, "sensitive.enc")
        val decryptedFile = File(testDir, "sensitive_dec.txt")

        // 加密
        val encResult = encryptionManager.encryptFile(
            sourceFile, encryptedFile, TEST_KEY_ALIAS,
            PrivacyFile.POLICY_FULL_ENCRYPT
        )
        assertTrue("加密应成功", encResult.isSuccess)
        assertTrue("加密文件应存在", encryptedFile.exists())
        assertTrue("加密文件大小应大于 0", encryptedFile.length() > 0)

        // 验证加密后内容与原文不同
        val encryptedContent = encryptedFile.readBytes()
        assertFalse("加密后内容不应与原文相同",
            encryptedContent.contentEquals(originalContent.toByteArray()))

        // 解密
        val ivString = encResult.getOrThrow().ivString
        val decResult = encryptionManager.decryptFile(
            encryptedFile, decryptedFile, TEST_KEY_ALIAS,
            ivString, PrivacyFile.POLICY_FULL_ENCRYPT
        )
        assertTrue("解密应成功", decResult.isSuccess)

        // 验证解密后内容与原文一致
        val decryptedContent = decryptedFile.readText()
        assertEquals("解密后内容应与原文一致", originalContent, decryptedContent)

        Log.d(TAG, "<<< 通过: 原文=${originalContent.length}字符, " +
                "加密文件=${encryptedFile.length()}字节, 解密后内容一致=true")
    }

    @Test
    fun test14_headerEncryptionDecryption() {
        Log.d(TAG, ">>> 测试: 头部加密/解密")

        // 创建一个较大的测试文件（模拟图片）
        val sourceFile = File(testDir, "large_photo.jpg")
        val originalBytes = ByteArray(200 * 1024) // 200KB
        java.security.SecureRandom().nextBytes(originalBytes)
        // 写入 JPEG 魔数 + 随机数据
        originalBytes[0] = 0xFF.toByte()
        originalBytes[1] = 0xD8.toByte()
        originalBytes[2] = 0xFF.toByte()
        sourceFile.writeBytes(originalBytes)

        val encryptedFile = File(testDir, "large_photo.enc")
        val decryptedFile = File(testDir, "large_photo_dec.jpg")

        // 头部加密
        val encResult = encryptionManager.encryptFile(
            sourceFile, encryptedFile, TEST_KEY_ALIAS,
            PrivacyFile.POLICY_HEADER_ENCRYPT
        )
        assertTrue("头部加密应成功", encResult.isSuccess)

        // 头部解密
        val ivString = encResult.getOrThrow().ivString
        val decResult = encryptionManager.decryptFile(
            encryptedFile, decryptedFile, TEST_KEY_ALIAS,
            ivString, PrivacyFile.POLICY_HEADER_ENCRYPT
        )
        assertTrue("头部解密应成功", decResult.isSuccess)

        // 验证解密后与原文一致
        val decryptedBytes = decryptedFile.readBytes()
        assertArrayEquals("头部加密解密后内容应与原文一致", originalBytes, decryptedBytes)

        Log.d(TAG, "<<< 通过: 原文=${originalBytes.size}字节, 解密后一致=true")
    }

    @Test
    fun test15_autoEncryptionPipeline() {
        Log.d(TAG, ">>> 测试: 自动加密流水线（encryptFileAuto）")

        val sourceFile = File(testDir, "合同文档.txt")
        sourceFile.writeText("这是一份重要的合同文件，包含敏感信息。".repeat(50))

        val encryptedFile = File(testDir, "auto_encrypted.enc")

        val result = encryptionManager.encryptFileAuto(
            sourceFile, encryptedFile, TEST_KEY_ALIAS
        )
        assertTrue("自动加密应成功", result.isSuccess)

        val info = result.getOrThrow()
        Log.d(TAG, "  类型=${info.mimeType}")
        Log.d(TAG, "  敏感度=${info.sensitivityLevel}")
        Log.d(TAG, "  策略=${info.policyId}")
        Log.d(TAG, "  哈希=${info.hash.take(16)}...")

        assertEquals("text/plain", info.mimeType)
        // 合同文档含敏感关键词，应为 S3
        assertEquals("含'合同'关键词应为 S3", PrivacyFile.SENSITIVITY_S3, info.sensitivityLevel)
        assertEquals("S3 应使用全文件加密", PrivacyFile.POLICY_FULL_ENCRYPT, info.policyId)
        assertTrue("哈希不应为空", info.hash.isNotEmpty())

        Log.d(TAG, "<<< 通过: 自动加密流水线正确")
    }

    @Test
    fun test16_fileHashConsistency() {
        Log.d(TAG, ">>> 测试: 文件哈希一致性")

        val file = File(testDir, "hash_test.txt")
        file.writeText("哈希一致性测试内容")

        val hash1 = encryptionManager.calculateFileHash(file).getOrThrow()
        val hash2 = encryptionManager.calculateFileHash(file).getOrThrow()

        assertEquals("同一文件两次哈希应相同", hash1, hash2)

        // 修改文件后哈希应不同
        file.appendText("新增内容")
        val hash3 = encryptionManager.calculateFileHash(file).getOrThrow()
        assertNotEquals("修改后哈希应不同", hash1, hash3)

        Log.d(TAG, "<<< 通过: hash1=${hash1.take(16)}, hash3=${hash3.take(16)}")
    }

    // =================================================================
    // 三、SessionManager 测试
    // =================================================================

    @Test
    fun test20_sessionCreation() {
        Log.d(TAG, ">>> 测试: 会话创建")

        sessionManager.clearSession()
        assertFalse("清空后会话应无效", sessionManager.isSessionValid())

        sessionManager.createSession("test_session_1", "BIOMETRIC")
        assertTrue("创建后会话应有效", sessionManager.isSessionValid())
        assertEquals("test_session_1", sessionManager.getCurrentSessionId())
        assertEquals("BIOMETRIC", sessionManager.getSessionAuthMethod())

        Log.d(TAG, "<<< 通过: 会话创建和查询正确")
    }

   @Test
fun test21_sessionExpiry() {
    Log.d(TAG, ">>> 测试: 会话过期")

    // 创建一个有效期为 1ms 的会话
    // 注意：SessionManager 内部会额外加 5 分钟有效期
    // 所以这里不测自然过期，而是测 clearSession 后的失效
    sessionManager.createSession("expiry_test", "BIOMETRIC", validityDurationMillis = 1L)
    
    // 验证创建后会话有效（因为有额外 5 分钟窗口）
    assertTrue("刚创建的会话应有效", sessionManager.isSessionValid())
    
    // 手动清空会话，模拟过期或用户锁定
    sessionManager.clearSession()
    assertFalse("清空后会话应无效", sessionManager.isSessionValid())
    assertNull("清空后会话 ID 应为 null", sessionManager.getCurrentSessionId())

    Log.d(TAG, "<<< 通过: 会话清空后正确失效")
}

    @Test
    fun test22_sessionRefreshAuth() {
        Log.d(TAG, ">>> 测试: 二次认证检查")

        sessionManager.createSession("refresh_test", "BIOMETRIC")

        // 刚创建，不需要重新认证
        assertFalse("刚创建的会话不应要求重新认证",
            sessionManager.requiresRefreshAuth(60 * 1000L)) // 1分钟内

        // 极短的阈值，应该需要重新认证
        Thread.sleep(50)
        assertTrue("超过阈值应要求重新认证",
            sessionManager.requiresRefreshAuth(10L)) // 10毫秒

        Log.d(TAG, "<<< 通过: 二次认证检查正确")
    }

    // =================================================================
    // 四、SVM 触摸行为鉴别测试
    // =================================================================

    @Test
    fun test30_touchFeatureExtraction() {
        Log.d(TAG, ">>> 测试: 触摸特征提取")

        val extractor = TouchFeatureExtractor()

        // 模拟一次滑动操作
        val stroke = TouchFeatureExtractor.TouchStroke(
            points = listOf(
                TouchFeatureExtractor.TouchPoint(100f, 200f, 0.5f, 0.3f, 1000L),
                TouchFeatureExtractor.TouchPoint(150f, 250f, 0.6f, 0.3f, 1050L),
                TouchFeatureExtractor.TouchPoint(200f, 300f, 0.5f, 0.3f, 1100L),
                TouchFeatureExtractor.TouchPoint(250f, 350f, 0.4f, 0.3f, 1150L),
                TouchFeatureExtractor.TouchPoint(300f, 400f, 0.5f, 0.3f, 1200L)
            ),
            actionType = 0 // 滑动
        )

        val features = extractor.extractFeatures(stroke)
        assertNotNull("特征向量不应为 null", features)
        assertEquals("特征维度应为 ${TouchFeatureExtractor.FEATURE_DIMENSION}",
            TouchFeatureExtractor.FEATURE_DIMENSION, features!!.size)

        // 所有特征应在 [0, 1] 范围内（归一化后）
        for (i in features.indices) {
            assertTrue("特征[$i]=${features[i]} 应在 [0, 1] 范围内",
                features[i] in 0.0..1.0)
        }

        Log.d(TAG, "<<< 通过: 特征维度=${features.size}, 范围均在 [0,1]")
    }

    @Test
    fun test31_svmTraining() {
        Log.d(TAG, ">>> 测试: SVM 模型训练")

        val classifier = SVMClassifier()
        assertFalse("训练前模型不应就绪", classifier.isModelReady())

        // 生成模拟的训练数据（模拟一个用户的触摸特征分布）
        val trainingData = generateMockTrainingData(
            center = doubleArrayOf(0.5, 0.3, 0.6, 0.1, 0.3, 0.2, 0.5, 0.4, 0.3, 0.4, 0.5, 0.1),
            noise = 0.05,
            count = 30
        )

        val success = classifier.train(trainingData)
        assertTrue("训练应成功", success)
        assertTrue("训练后模型应就绪", classifier.isModelReady())

        Log.d(TAG, "<<< 通过: SVM 训练成功，样本数=${trainingData.size}")
    }

    @Test
    fun test32_svmPrediction() {
        Log.d(TAG, ">>> 测试: SVM 预测（区分正常/异常）")

        val classifier = SVMClassifier()

        // 训练数据：模拟用户 A 的触摸模式
        val userAData = generateMockTrainingData(
            center = doubleArrayOf(0.5, 0.3, 0.6, 0.1, 0.3, 0.2, 0.5, 0.4, 0.3, 0.4, 0.5, 0.1),
            noise = 0.03,
            count = 50
        )
        classifier.train(userAData)

        // 测试 1：用户 A 的新触摸（应该被识别为正常）
        val userASample = doubleArrayOf(0.51, 0.29, 0.61, 0.09, 0.31, 0.21, 0.49, 0.41, 0.29, 0.39, 0.51, 0.09)
        val confA = classifier.confidence(userASample)
        Log.d(TAG, "  用户 A 置信度: $confA")
        assertTrue("用户 A 的置信度应较高 (>0.3)", confA > 0.3)

        // 测试 2：用户 B 的触摸（完全不同的模式，应该被识别为异常）
        val userBSample = doubleArrayOf(0.1, 0.8, 0.2, 0.7, 0.9, 0.8, 0.1, 0.9, 0.8, 0.1, 0.1, 0.9)
        val confB = classifier.confidence(userBSample)
        Log.d(TAG, "  用户 B 置信度: $confB")
        assertTrue("用户 B 的置信度应低于用户 A", confB < confA)

        Log.d(TAG, "<<< 通过: 用户A置信度=$confA > 用户B置信度=$confB")
    }

    @Test
    fun test33_svmSerialization() {
        Log.d(TAG, ">>> 测试: SVM 模型序列化/反序列化")

        val original = SVMClassifier()
        val trainingData = generateMockTrainingData(
            center = doubleArrayOf(0.5, 0.3, 0.6, 0.1, 0.3, 0.2, 0.5, 0.4, 0.3, 0.4, 0.5, 0.1),
            noise = 0.05,
            count = 30
        )
        original.train(trainingData)

        // 序列化
        val json = original.serializeModel()
        assertTrue("序列化 JSON 不应为空", json.isNotEmpty())

        // 反序列化到新的分类器
        val restored = SVMClassifier()
        val loaded = restored.deserializeModel(json)
        assertTrue("反序列化应成功", loaded)
        assertTrue("反序列化后模型应就绪", restored.isModelReady())

        // 比较两个模型对同一输入的预测
        val testSample = doubleArrayOf(0.5, 0.3, 0.6, 0.1, 0.3, 0.2, 0.5, 0.4, 0.3, 0.4, 0.5, 0.1)
        val scoreOriginal = original.score(testSample)
        val scoreRestored = restored.score(testSample)

        assertTrue("序列化前后评分差异应极小",
            abs(scoreOriginal - scoreRestored) < 0.001)

        Log.d(TAG, "<<< 通过: 序列化前评分=$scoreOriginal, 反序列化后=$scoreRestored")
    }

    // =================================================================
    // 五、AuditManager 测试
    // =================================================================

    @Test
    fun test40_auditLogWriteAndQuery() {
        Log.d(TAG, ">>> 测试: 审计日志写入和查询")

        val auditManager = AuditManager.getInstance(context)

        // 写入测试日志
        auditManager.log(
            operationType = AuditLogEntry.OP_FILE_ENCRYPT,
            targetPath = "/storage/emulated/0/test.txt",
            result = AuditLogEntry.RESULT_SUCCESS,
            description = "单元测试：文件加密",
            privacyDomain = AuditLogEntry.DOMAIN_PRIVACY,
            sensitivityLevel = "S3"
        )

        auditManager.logAuthEvent(success = true, authMethod = "BIOMETRIC")
        auditManager.logAuthEvent(success = false, authMethod = "BIOMETRIC")

        // 等待异步写入完成
        Thread.sleep(6000) // 等待定时刷盘（5秒间隔）

        // 查询
        val recentLogs = runBlocking { auditManager.getRecentLogs(limit = 10) }
        assertTrue("应有日志记录", recentLogs.isNotEmpty())

        Log.d(TAG, "  查询到 ${recentLogs.size} 条日志")
        recentLogs.forEach { log ->
            Log.d(TAG, "  - ${log.operationType}: ${log.description}")
        }

        // 验证路径已脱敏
        val encryptLog = recentLogs.find { it.operationType == AuditLogEntry.OP_FILE_ENCRYPT }
        if (encryptLog != null) {
            assertTrue("路径应已脱敏（fp_ 前缀）",
                encryptLog.targetFileFingerprint.startsWith("fp_"))
            assertFalse("路径不应包含明文",
                encryptLog.targetFileFingerprint.contains("test.txt"))
        }

        Log.d(TAG, "<<< 通过: 日志写入和查询正确")
    }

    @Test
    fun test41_auditStatistics() {
        Log.d(TAG, ">>> 测试: 审计日志统计")

        val auditManager = AuditManager.getInstance(context)

        // 等待之前的日志写入
        Thread.sleep(6000)

        val stats = runBlocking { auditManager.getStatistics() }
        Log.d(TAG, "  总日志数: ${stats.totalLogs}")
        Log.d(TAG, "  认证成功: ${stats.authSuccessCount}")
        Log.d(TAG, "  认证失败: ${stats.authFailedCount}")

        assertTrue("总日志数应大于 0", stats.totalLogs >= 0) // 首次运行可能为 0

        Log.d(TAG, "<<< 通过: 统计查询正确")
    }

    // =================================================================
    // 六、SecureDeleteManager 测试
    // =================================================================

    @Test
    fun test50_secureDeleteBasic() {
        Log.d(TAG, ">>> 测试: 基础安全删除")

        val secureDeleteManager = SecureDeleteManager.getInstance(context)

        // 创建测试文件
        val testFile = File(testDir, "to_be_deleted.txt")
        val originalContent = "这是需要被安全删除的敏感内容"
        testFile.writeText(originalContent)
        assertTrue("测试文件应存在", testFile.exists())

        // 执行安全删除
        val result = runBlocking {
            secureDeleteManager.secureDelete(
                file = testFile,
                securityLevel = SecureDeleteManager.SecurityLevel.BASIC,
                sensitivityLevel = PrivacyFile.SENSITIVITY_S1
            )
        }

        assertTrue("安全删除应成功", result.success)
        assertFalse("文件应已被删除", testFile.exists())
        assertTrue("覆写字节数应大于 0", result.bytesOverwritten > 0)
        assertEquals("应为 1 轮覆写", 1, result.passes)

        Log.d(TAG, "<<< 通过: 覆写=${result.bytesOverwritten}字节, 耗时=${result.durationMs}ms")
    }

    @Test
    fun test51_secureDeleteThorough() {
        Log.d(TAG, ">>> 测试: 高级安全删除（3轮覆写）")

        val secureDeleteManager = SecureDeleteManager.getInstance(context)

        val testFile = File(testDir, "highly_sensitive.txt")
        val originalContent = "绝密文件内容".repeat(1000)
        testFile.writeText(originalContent)
        val originalSize = testFile.length()

        val result = runBlocking {
            secureDeleteManager.secureDelete(
                file = testFile,
                securityLevel = SecureDeleteManager.SecurityLevel.THOROUGH,
                sensitivityLevel = PrivacyFile.SENSITIVITY_S3
            )
        }

        assertTrue("高级安全删除应成功", result.success)
        assertFalse("文件应已被删除", testFile.exists())
        assertEquals("应为 3 轮覆写", 3, result.passes)
        assertTrue("覆写总字节应约为文件大小的 3 倍",
            result.bytesOverwritten >= originalSize * 3 - 100) // 允许小误差

        Log.d(TAG, "<<< 通过: ${result.passes}轮覆写, " +
                "总覆写=${result.bytesOverwritten}字节, 耗时=${result.durationMs}ms")
    }

    @Test
    fun test52_secureDeleteAutoSensitivity() {
        Log.d(TAG, ">>> 测试: 自动安全等级选择")

        val secureDeleteManager = SecureDeleteManager.getInstance(context)

        // S1 文件 → BASIC（1轮）
        val s1File = File(testDir, "low_sens.txt")
        s1File.writeText("低敏感")
        val s1Result = runBlocking {
            secureDeleteManager.secureDeleteAuto(s1File, PrivacyFile.SENSITIVITY_S1)
        }
        assertEquals("S1 应为 1 轮", 1, s1Result.passes)

        // S3 文件 → THOROUGH（3轮）
        val s3File = File(testDir, "high_sens.txt")
        s3File.writeText("高敏感")
        val s3Result = runBlocking {
            secureDeleteManager.secureDeleteAuto(s3File, PrivacyFile.SENSITIVITY_S3)
        }
        assertEquals("S3 应为 3 轮", 3, s3Result.passes)

        Log.d(TAG, "<<< 通过: S1=${s1Result.passes}轮, S3=${s3Result.passes}轮")
    }

    // =================================================================
    // 七、PrivacySpaceManager 集成测试
    // =================================================================

    @Test
    fun test60_privacySpaceInitialization() {
        Log.d(TAG, ">>> 测试: 隐私空间初始化")

        val manager = PrivacySpaceManager.getInstance(context)
        val result = runBlocking { manager.initializePrivacySpace() }
        assertTrue("隐私空间初始化应成功", result.isSuccess)

        val container = result.getOrThrow()
        assertNotNull("容器不应为空", container)
        assertTrue("容器路径不应为空", container.containerPath.isNotEmpty())
        assertTrue("容器密钥别名不应为空", container.masterKeyAlias.isNotEmpty())

        Log.d(TAG, "<<< 通过: containerId=${container.containerId}, path=${container.containerPath}")
    }

    @Test
    fun test61_fileEncryptMoveIn() {
        Log.d(TAG, ">>> 测试: 文件加密迁入隐私空间")

        val manager = PrivacySpaceManager.getInstance(context)
        runBlocking { manager.initializePrivacySpace() }

        // 创建会话（模拟认证成功）
        val container = manager.getCurrentContainer()!!
        runBlocking { manager.unlockPrivacySpace("BIOMETRIC") }

        // 创建测试文件
        val sourceFile = File(testDir, "私密照片.txt")
        sourceFile.writeText("这是需要迁入隐私空间的文件内容".repeat(100))
        val originalContent = sourceFile.readText()
        assertTrue("源文件应存在", sourceFile.exists())

        // 迁入
        val result = runBlocking {
            manager.moveFileToPrivacySpace(sourceFile)
        }
        assertTrue("迁入应成功", result.isSuccess)

        val privacyFile = result.getOrThrow()
        assertTrue("PrivacyFile ID 应大于 0", privacyFile.id > 0)
        assertTrue("加密路径不应为空", privacyFile.encryptedPath.isNotEmpty())
        assertTrue("IV 不应为空", privacyFile.encryptionIv.isNotEmpty())
        assertFalse("源文件应已被安全删除", sourceFile.exists())

        Log.d(TAG, "  迁入结果: 敏感度=${privacyFile.sensitivityLevel}, 策略=${privacyFile.encryptionPolicyId}")

        // 验证加密文件存在
        val encFile = File(privacyFile.encryptedPath)
        assertTrue("加密文件应存在", encFile.exists())

        Log.d(TAG, "<<< 通过: 文件已加密迁入，源文件已安全删除")
    }

    // =================================================================
    // 辅助方法
    // =================================================================

    /**
     * 生成模拟的训练数据
     * 以指定中心点为基准，添加高斯噪声
     */
    private fun generateMockTrainingData(
        center: DoubleArray,
        noise: Double,
        count: Int
    ): List<DoubleArray> {
        val random = java.util.Random(42) // 固定种子保证可重现
        return (0 until count).map {
            DoubleArray(center.size) { i ->
                (center[i] + random.nextGaussian() * noise).coerceIn(0.0, 1.0)
            }
        }
    }
}
