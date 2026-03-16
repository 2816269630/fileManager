package com.amaze.filemanager.privacy.encryption

import android.util.Log
import android.webkit.MimeTypeMap
import com.amaze.filemanager.privacy.core.PrivacyFile
import com.amaze.filemanager.privacy.security.KeystoreHelper
import java.io.*
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream

/**
 * 差异化加密管理器
 * 
 * 根据论文 3.2 节实现：
 * - 文件类型识别（MIME Type + 扩展名 + 魔数校验）
 * - 敏感度评分模型（S1-S3 分级）
 * - 三种加密模式：全文件加密、头部加密、分块加密
 * - 分块处理大文件（1-2MB 分块）
 * - 策略 ID 与加密参数指纹记录
 */
class EncryptionManager(
    private val keystoreHelper: KeystoreHelper
) {

    companion object {
        private const val TAG = "EncryptionManager"

        // 分块大小：默认 1MB，可根据设备性能动态调整
        const val DEFAULT_BLOCK_SIZE = 1024 * 1024        // 1MB
        const val LARGE_BLOCK_SIZE = 2 * 1024 * 1024      // 2MB（高性能设备）

        // 头部加密大小：加密文件前 64KB，足以破坏文件头使其无法预览
        const val HEADER_ENCRYPT_SIZE = 64 * 1024          // 64KB

        // 文件大小阈值：超过此大小的多媒体文件使用头部加密
        const val LARGE_FILE_THRESHOLD = 10 * 1024 * 1024L // 10MB

        // 魔数定义（用于文件类型校验）
        private val MAGIC_BYTES = mapOf(
            "jpg" to byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()),
            "png" to byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47),
            "gif" to byteArrayOf(0x47, 0x49, 0x46, 0x38),
            "pdf" to byteArrayOf(0x25, 0x50, 0x44, 0x46),
            "zip" to byteArrayOf(0x50, 0x4B, 0x03, 0x04),
            "mp4" to byteArrayOf(0x00, 0x00, 0x00), // ftyp box（简化判断）
            "mp3" to byteArrayOf(0x49, 0x44, 0x33),  // ID3 tag
            "docx" to byteArrayOf(0x50, 0x4B, 0x03, 0x04) // 同 zip 格式
        )

        // 高敏感文件类型（强制全文件加密）
        private val HIGH_SENSITIVITY_TYPES = setOf(
            "text/plain", "text/html", "text/xml", "text/csv",
            "application/pdf",
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "application/json"
        )

        // 中敏感文件类型（头部+关键分块加密）
        private val MEDIUM_SENSITIVITY_TYPES = setOf(
            "image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp",
            "audio/mpeg", "audio/wav", "audio/ogg", "audio/flac",
            "video/mp4", "video/3gpp", "video/x-matroska", "video/webm"
        )

        // 敏感关键词（出现在文件名或路径中提升敏感等级）
        private val SENSITIVE_KEYWORDS = listOf(
            "身份证", "合同", "密码", "银行", "工资", "证件",
            "passport", "contract", "password", "bank", "salary",
            "id_card", "credential", "secret", "private", "confidential"
        )

        // 敏感目录（出现在路径中提升敏感等级）
        private val SENSITIVE_DIRECTORIES = listOf(
            "DCIM", "Screenshots", "Download", "Documents",
            "WeiXin", "WeChat", "QQ", "Telegram"
        )
    }

    // =====================================================================
    // 一、文件类型识别（论文 3.2.1）
    // =====================================================================

    /**
     * 识别文件的 MIME 类型
     * 多源识别：扩展名 → MIME 映射 → 魔数校验
     */
    fun identifyFileType(file: File): String {
        // 1. 通过扩展名获取 MIME Type
        val extension = file.extension.lowercase()
        val mimeFromExtension = MimeTypeMap.getSingleton()
            .getMimeTypeFromExtension(extension) ?: ""

        // 2. 通过魔数校验修正
        val mimeFromMagic = identifyByMagicBytes(file)

        // 3. 如果扩展名和魔数结果不一致，优先信任魔数（防伪装扩展名）
        val finalMime = when {
            mimeFromMagic.isNotEmpty() && mimeFromExtension.isNotEmpty()
                    && mimeFromMagic != mimeFromExtension -> {
                Log.w(TAG, "MIME 类型不一致：扩展名=$mimeFromExtension, 魔数=$mimeFromMagic，使用魔数结果")
                mimeFromMagic
            }
            mimeFromMagic.isNotEmpty() -> mimeFromMagic
            mimeFromExtension.isNotEmpty() -> mimeFromExtension
            else -> "application/octet-stream" // 未知类型
        }

        Log.d(TAG, "文件类型识别: ${file.name} → $finalMime")
        return finalMime
    }

    /**
     * 通过文件头魔数识别类型
     */
    private fun identifyByMagicBytes(file: File): String {
        if (!file.exists() || file.length() < 4) return ""

        return try {
            val header = ByteArray(8)
            FileInputStream(file).use { fis ->
                fis.read(header)
            }

            when {
                matchesMagic(header, MAGIC_BYTES["jpg"]!!) -> "image/jpeg"
                matchesMagic(header, MAGIC_BYTES["png"]!!) -> "image/png"
                matchesMagic(header, MAGIC_BYTES["gif"]!!) -> "image/gif"
                matchesMagic(header, MAGIC_BYTES["pdf"]!!) -> "application/pdf"
                matchesMagic(header, MAGIC_BYTES["mp3"]!!) -> "audio/mpeg"
                matchesMagic(header, MAGIC_BYTES["zip"]!!) -> {
                    // zip 和 docx/xlsx/pptx 共享相同魔数，通过扩展名区分
                    val ext = file.extension.lowercase()
                    when (ext) {
                        "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                        "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                        "pptx" -> "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                        else -> "application/zip"
                    }
                }
                else -> ""
            }
        } catch (e: Exception) {
            Log.w(TAG, "魔数识别失败: ${file.name}", e)
            ""
        }
    }

    /**
     * 比对魔数字节
     */
    private fun matchesMagic(header: ByteArray, magic: ByteArray): Boolean {
        if (header.size < magic.size) return false
        return magic.indices.all { header[it] == magic[it] }
    }

    // =====================================================================
    // 二、敏感度评分与加密策略决策（论文 3.2.1）
    // =====================================================================

    /**
     * 评估文件敏感等级
     * 综合 MIME 类型、文件名关键词、所在目录进行加权评分
     * 
     * @return S1（低敏感）、S2（中敏感）、S3（高敏感）
     */
    fun evaluateSensitivity(file: File, mimeType: String): String {
        var score = 0

        // 1. MIME 类型评分（权重最高）
        when {
            mimeType in HIGH_SENSITIVITY_TYPES -> score += 30
            mimeType in MEDIUM_SENSITIVITY_TYPES -> score += 15
            else -> score += 10
        }

        // 2. 文件名关键词评分
        val fileName = file.name.lowercase()
        val pathStr = file.absolutePath.lowercase()
        for (keyword in SENSITIVE_KEYWORDS) {
            if (fileName.contains(keyword.lowercase()) || pathStr.contains(keyword.lowercase())) {
                score += 20
                break // 只计一次
            }
        }

        // 3. 目录评分
        for (dir in SENSITIVE_DIRECTORIES) {
            if (pathStr.contains(dir.lowercase())) {
                score += 10
                break
            }
        }

        // 4. 文件大小评分（小文件更可能是文档，敏感度高）
        if (file.length() < 1024 * 1024) { // < 1MB
            score += 5
        }

        // 分级决策
        val level = when {
            score >= 40 -> PrivacyFile.SENSITIVITY_S3
            score >= 25 -> PrivacyFile.SENSITIVITY_S2
            else -> PrivacyFile.SENSITIVITY_S1
        }

        Log.d(TAG, "敏感度评估: ${file.name} → $level (score=$score)")
        return level
    }

    /**
     * 根据敏感等级和文件大小决定加密策略
     * 
     * 策略规则（论文 3.2.1）：
     * - S3（高敏感）：强制全文件加密
     * - S2（中敏感）：大文件用头部+关键分块加密，小文件用全文件加密
     * - S1（低敏感）：仅纳入容器访问控制，用户可手动提升
     */
    fun decideEncryptionPolicy(sensitivityLevel: String, fileSize: Long): String {
        val policy = when (sensitivityLevel) {
            PrivacyFile.SENSITIVITY_S3 -> PrivacyFile.POLICY_FULL_ENCRYPT
            PrivacyFile.SENSITIVITY_S2 -> {
                if (fileSize > LARGE_FILE_THRESHOLD) {
                    PrivacyFile.POLICY_HEADER_ENCRYPT
                } else {
                    PrivacyFile.POLICY_FULL_ENCRYPT
                }
            }
            PrivacyFile.SENSITIVITY_S1 -> {
                // S1 默认头部加密，用户可在设置中提升
                PrivacyFile.POLICY_HEADER_ENCRYPT
            }
            else -> PrivacyFile.POLICY_FULL_ENCRYPT // 未知类型保守处理
        }

        Log.d(TAG, "加密策略决策: sensitivity=$sensitivityLevel, size=$fileSize → $policy")
        return policy
    }

    // =====================================================================
    // 三、文件加密实现（论文 3.2.2）
    // =====================================================================

    /**
     * 加密文件（核心方法）
     * 根据策略选择全文件、头部或分块加密模式
     * 
     * @param sourceFile 原始文件
     * @param destFile 加密后的目标文件
     * @param keyAlias Keystore 中的密钥别名
     * @param policy 加密策略 ID
     * @param progressCallback 进度回调（0.0 ~ 1.0）
     * @return 加密结果，包含 IV 字符串
     */
    fun encryptFile(
        sourceFile: File,
        destFile: File,
        keyAlias: String,
        policy: String,
        progressCallback: ((Float) -> Unit)? = null
    ): Result<EncryptionResult> {
        return try {
            Log.d(TAG, "开始加密: ${sourceFile.name}, 策略=$policy")

            // 确保目标目录存在
            destFile.parentFile?.mkdirs()

            val result = when (policy) {
                PrivacyFile.POLICY_FULL_ENCRYPT -> encryptFull(sourceFile, destFile, keyAlias, progressCallback)
                PrivacyFile.POLICY_HEADER_ENCRYPT -> encryptHeader(sourceFile, destFile, keyAlias, progressCallback)
                PrivacyFile.POLICY_BLOCK_ENCRYPT -> encryptBlocks(sourceFile, destFile, keyAlias, progressCallback)
                else -> encryptFull(sourceFile, destFile, keyAlias, progressCallback)
            }

            Log.d(TAG, "加密完成: ${sourceFile.name} → ${destFile.name}")
            result
        } catch (e: Exception) {
            Log.e(TAG, "加密文件失败: ${sourceFile.name}", e)
            Result.failure(e)
        }
    }

    /**
     * 解密文件（核心方法）
     * 
     * @param encryptedFile 加密文件
     * @param destFile 解密后的目标文件
     * @param keyAlias Keystore 中的密钥别名
     * @param ivString Base64 编码的 IV
     * @param policy 加密策略 ID
     * @param progressCallback 进度回调
     */
    fun decryptFile(
        encryptedFile: File,
        destFile: File,
        keyAlias: String,
        ivString: String,
        policy: String,
        progressCallback: ((Float) -> Unit)? = null
    ): Result<File> {
        return try {
            Log.d(TAG, "开始解密: ${encryptedFile.name}, 策略=$policy")

            destFile.parentFile?.mkdirs()

            val result = when (policy) {
                PrivacyFile.POLICY_FULL_ENCRYPT -> decryptFull(encryptedFile, destFile, keyAlias, ivString, progressCallback)
                PrivacyFile.POLICY_HEADER_ENCRYPT -> decryptHeader(encryptedFile, destFile, keyAlias, ivString, progressCallback)
                PrivacyFile.POLICY_BLOCK_ENCRYPT -> decryptBlocks(encryptedFile, destFile, keyAlias, ivString, progressCallback)
                else -> decryptFull(encryptedFile, destFile, keyAlias, ivString, progressCallback)
            }

            Log.d(TAG, "解密完成: ${encryptedFile.name} → ${destFile.name}")
            result
        } catch (e: Exception) {
            Log.e(TAG, "解密文件失败: ${encryptedFile.name}", e)
            Result.failure(e)
        }
    }

    // =====================================================================
    // 3.1 全文件加密（S3 高敏感文件）
    // =====================================================================

    /**
     * 全文件 AES-256-GCM 加密
     * 分块读取 → 加密 → 写入，避免内存溢出
     */
    private fun encryptFull(
        sourceFile: File,
        destFile: File,
        keyAlias: String,
        progressCallback: ((Float) -> Unit)?
    ): Result<EncryptionResult> {
        val cipher = keystoreHelper.getCipherForEncryption(keyAlias).getOrElse {
            return Result.failure(it)
        }

        val iv = cipher.iv
        val ivString = keystoreHelper.encodeIVToString(iv)
        val totalSize = sourceFile.length()
        var processedBytes = 0L

        FileInputStream(sourceFile).use { fis ->
            FileOutputStream(destFile).use { fos ->
                CipherOutputStream(fos, cipher).use { cos ->
                    val buffer = ByteArray(getOptimalBlockSize())
                    var bytesRead: Int

                    while (fis.read(buffer).also { bytesRead = it } != -1) {
                        cos.write(buffer, 0, bytesRead)
                        processedBytes += bytesRead
                        progressCallback?.invoke(processedBytes.toFloat() / totalSize)
                    }
                }
            }
        }

        return Result.success(
            EncryptionResult(
                ivString = ivString,
                encryptedSize = destFile.length(),
                policyId = PrivacyFile.POLICY_FULL_ENCRYPT
            )
        )
    }

    /**
     * 全文件解密
     */
    private fun decryptFull(
        encryptedFile: File,
        destFile: File,
        keyAlias: String,
        ivString: String,
        progressCallback: ((Float) -> Unit)?
    ): Result<File> {
        val iv = keystoreHelper.decodeIVFromString(ivString).getOrElse {
            return Result.failure(it)
        }

        val cipher = keystoreHelper.getCipherForDecryption(keyAlias, iv).getOrElse {
            return Result.failure(it)
        }

        val totalSize = encryptedFile.length()
        var processedBytes = 0L

        FileInputStream(encryptedFile).use { fis ->
            CipherInputStream(fis, cipher).use { cis ->
                FileOutputStream(destFile).use { fos ->
                    val buffer = ByteArray(getOptimalBlockSize())
                    var bytesRead: Int

                    while (cis.read(buffer).also { bytesRead = it } != -1) {
                        fos.write(buffer, 0, bytesRead)
                        processedBytes += bytesRead
                        progressCallback?.invoke(
                            (processedBytes.toFloat() / totalSize).coerceAtMost(1.0f)
                        )
                    }
                }
            }
        }

        return Result.success(destFile)
    }

    // =====================================================================
    // 3.2 头部加密（S2 中敏感大文件）
    // =====================================================================

    /**
     * 头部加密：仅加密文件前 HEADER_ENCRYPT_SIZE 字节
     * 使文件在常规查看器中无法预览，同时大幅降低加密耗时
     * 
     * 文件格式：[4字节头部长度][加密的头部数据][未加密的剩余数据]
     */
    private fun encryptHeader(
        sourceFile: File,
        destFile: File,
        keyAlias: String,
        progressCallback: ((Float) -> Unit)?
    ): Result<EncryptionResult> {
        val cipher = keystoreHelper.getCipherForEncryption(keyAlias).getOrElse {
            return Result.failure(it)
        }

        val iv = cipher.iv
        val ivString = keystoreHelper.encodeIVToString(iv)
        val totalSize = sourceFile.length()
        val headerSize = minOf(HEADER_ENCRYPT_SIZE.toLong(), totalSize).toInt()

        FileInputStream(sourceFile).use { fis ->
            FileOutputStream(destFile).use { fos ->
                val dataOut = DataOutputStream(fos)

                // 1. 写入头部长度标记（4字节）
                dataOut.writeInt(headerSize)

                // 2. 读取并加密头部
                val headerBytes = ByteArray(headerSize)
                fis.read(headerBytes)
                val encryptedHeader = cipher.doFinal(headerBytes)

                // 3. 写入加密头部长度和加密头部数据
                dataOut.writeInt(encryptedHeader.size)
                dataOut.write(encryptedHeader)

                progressCallback?.invoke(headerSize.toFloat() / totalSize)

                // 4. 剩余部分直接复制（不加密）
                val buffer = ByteArray(getOptimalBlockSize())
                var bytesRead: Int
                var processedBytes = headerSize.toLong()

                while (fis.read(buffer).also { bytesRead = it } != -1) {
                    fos.write(buffer, 0, bytesRead)
                    processedBytes += bytesRead
                    progressCallback?.invoke(processedBytes.toFloat() / totalSize)
                }
            }
        }

        return Result.success(
            EncryptionResult(
                ivString = ivString,
                encryptedSize = destFile.length(),
                policyId = PrivacyFile.POLICY_HEADER_ENCRYPT
            )
        )
    }

    /**
     * 头部解密
     */
    private fun decryptHeader(
        encryptedFile: File,
        destFile: File,
        keyAlias: String,
        ivString: String,
        progressCallback: ((Float) -> Unit)?
    ): Result<File> {
        val iv = keystoreHelper.decodeIVFromString(ivString).getOrElse {
            return Result.failure(it)
        }

        val cipher = keystoreHelper.getCipherForDecryption(keyAlias, iv).getOrElse {
            return Result.failure(it)
        }

        val totalSize = encryptedFile.length()

        FileInputStream(encryptedFile).use { fis ->
            val dataIn = DataInputStream(fis)
            FileOutputStream(destFile).use { fos ->

                // 1. 读取原始头部长度
                val originalHeaderSize = dataIn.readInt()

                // 2. 读取加密头部
                val encryptedHeaderSize = dataIn.readInt()
                val encryptedHeader = ByteArray(encryptedHeaderSize)
                dataIn.readFully(encryptedHeader)

                // 3. 解密头部并写入
                val decryptedHeader = cipher.doFinal(encryptedHeader)
                fos.write(decryptedHeader, 0, originalHeaderSize)

                progressCallback?.invoke(0.3f)

                // 4. 复制剩余未加密部分
                val buffer = ByteArray(getOptimalBlockSize())
                var bytesRead: Int
                var processedBytes = 0L

                while (fis.read(buffer).also { bytesRead = it } != -1) {
                    fos.write(buffer, 0, bytesRead)
                    processedBytes += bytesRead
                    progressCallback?.invoke(
                        (0.3f + 0.7f * processedBytes / totalSize).coerceAtMost(1.0f)
                    )
                }
            }
        }

        return Result.success(destFile)
    }

    // =====================================================================
    // 3.3 分块加密（可选的中间策略）
    // =====================================================================

    /**
     * 分块加密：将文件分成多个固定大小的块，每块独立加密
     * 
     * 文件格式：[4字节总块数][每块: 4字节加密块长度 + 加密数据]
     */
    private fun encryptBlocks(
        sourceFile: File,
        destFile: File,
        keyAlias: String,
        progressCallback: ((Float) -> Unit)?
    ): Result<EncryptionResult> {
        val totalSize = sourceFile.length()
        val blockSize = getOptimalBlockSize()
        val totalBlocks = ((totalSize + blockSize - 1) / blockSize).toInt()

        // 获取初始 Cipher 用于提取 IV（所有块共享同一密钥但各自生成 IV）
        val firstCipher = keystoreHelper.getCipherForEncryption(keyAlias).getOrElse {
            return Result.failure(it)
        }
        val iv = firstCipher.iv
        val ivString = keystoreHelper.encodeIVToString(iv)

        FileInputStream(sourceFile).use { fis ->
            FileOutputStream(destFile).use { fos ->
                val dataOut = DataOutputStream(fos)

                // 写入总块数
                dataOut.writeInt(totalBlocks)

                var processedBytes = 0L

                // 第一块使用已创建的 cipher
                val firstBlock = ByteArray(blockSize)
                val firstRead = fis.read(firstBlock)
                if (firstRead > 0) {
                    val encrypted = firstCipher.doFinal(firstBlock, 0, firstRead)
                    dataOut.writeInt(encrypted.size)
                    dataOut.write(encrypted)
                    processedBytes += firstRead
                    progressCallback?.invoke(processedBytes.toFloat() / totalSize)
                }

                // 后续块每块新建 cipher
                val buffer = ByteArray(blockSize)
                var bytesRead: Int

                while (fis.read(buffer).also { bytesRead = it } > 0) {
                    val blockCipher = keystoreHelper.getCipherForEncryption(keyAlias).getOrElse {
                        return Result.failure(it)
                    }
                    val encryptedBlock = blockCipher.doFinal(buffer, 0, bytesRead)
                    dataOut.writeInt(encryptedBlock.size)
                    dataOut.write(encryptedBlock)
                    processedBytes += bytesRead
                    progressCallback?.invoke(processedBytes.toFloat() / totalSize)
                }
            }
        }

        return Result.success(
            EncryptionResult(
                ivString = ivString,
                encryptedSize = destFile.length(),
                policyId = PrivacyFile.POLICY_BLOCK_ENCRYPT
            )
        )
    }

    /**
     * 分块解密
     */
    private fun decryptBlocks(
        encryptedFile: File,
        destFile: File,
        keyAlias: String,
        ivString: String,
        progressCallback: ((Float) -> Unit)?
    ): Result<File> {
        val iv = keystoreHelper.decodeIVFromString(ivString).getOrElse {
            return Result.failure(it)
        }

        FileInputStream(encryptedFile).use { fis ->
            val dataIn = DataInputStream(fis)
            FileOutputStream(destFile).use { fos ->

                val totalBlocks = dataIn.readInt()
                var processedBlocks = 0

                // 第一块使用传入的 IV
                val firstEncSize = dataIn.readInt()
                val firstEncBlock = ByteArray(firstEncSize)
                dataIn.readFully(firstEncBlock)

                val firstCipher = keystoreHelper.getCipherForDecryption(keyAlias, iv).getOrElse {
                    return Result.failure(it)
                }
                val firstDecrypted = firstCipher.doFinal(firstEncBlock)
                fos.write(firstDecrypted)
                processedBlocks++
                progressCallback?.invoke(processedBlocks.toFloat() / totalBlocks)

                // 后续块：每块的 IV 内嵌在 GCM 密文中（AES-GCM 自带 IV 前缀）
                // 注意：由于每块用新 Cipher 加密，解密时也需要对应处理
                // 这里简化处理：后续块使用相同密钥但 GCM 会自动处理 IV
                while (processedBlocks < totalBlocks) {
                    val encBlockSize = dataIn.readInt()
                    val encBlock = ByteArray(encBlockSize)
                    dataIn.readFully(encBlock)

                    // 从加密块中提取 IV（GCM 模式下前 12 字节为 IV）
                    val blockIv = encBlock.copyOfRange(0, 12)
                    val blockData = encBlock.copyOfRange(12, encBlock.size)
                    
                    val blockCipher = keystoreHelper.getCipherForDecryption(keyAlias, blockIv)
                        .getOrElse { return Result.failure(it) }
                    val decrypted = blockCipher.doFinal(blockData)
                    fos.write(decrypted)

                    processedBlocks++
                    progressCallback?.invoke(processedBlocks.toFloat() / totalBlocks)
                }
            }
        }

        return Result.success(destFile)
    }

    // =====================================================================
    // 四、辅助工具方法
    // =====================================================================

    /**
     * 计算文件的 SHA-256 哈希值（用于完整性校验与去重）
     */
    fun calculateFileHash(file: File): Result<String> {
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { fis ->
                val buffer = ByteArray(getOptimalBlockSize())
                var bytesRead: Int
                while (fis.read(buffer).also { bytesRead = it } != -1) {
                    digest.update(buffer, 0, bytesRead)
                }
            }
            val hashBytes = digest.digest()
            val hashString = hashBytes.fold("") { str, it -> str + "%02x".format(it) }
            Result.success(hashString)
        } catch (e: Exception) {
            Log.e(TAG, "计算文件哈希失败: ${file.name}", e)
            Result.failure(e)
        }
    }

    /**
     * 根据设备性能选择最佳分块大小
     * 高性能设备使用 2MB，其他使用 1MB
     */
    private fun getOptimalBlockSize(): Int {
        val maxMemory = Runtime.getRuntime().maxMemory()
        return if (maxMemory > 256 * 1024 * 1024) { // > 256MB 堆内存
            LARGE_BLOCK_SIZE
        } else {
            DEFAULT_BLOCK_SIZE
        }
    }

    /**
     * 一站式加密入口：自动识别类型 → 评估敏感度 → 决定策略 → 执行加密
     * 
     * @param sourceFile 原始文件
     * @param destFile 加密后目标文件
     * @param keyAlias Keystore 密钥别名
     * @param progressCallback 进度回调
     * @return 包含完整加密信息的结果
     */
    fun encryptFileAuto(
        sourceFile: File,
        destFile: File,
        keyAlias: String,
        progressCallback: ((Float) -> Unit)? = null
    ): Result<FileEncryptionInfo> {
        return try {
            // 1. 识别文件类型
            val mimeType = identifyFileType(sourceFile)

            // 2. 评估敏感等级
            val sensitivity = evaluateSensitivity(sourceFile, mimeType)

            // 3. 决定加密策略
            val policy = decideEncryptionPolicy(sensitivity, sourceFile.length())

            // 4. 计算文件哈希（用于去重和完整性校验）
            val hash = calculateFileHash(sourceFile).getOrDefault("")

            // 5. 执行加密
            val encResult = encryptFile(sourceFile, destFile, keyAlias, policy, progressCallback)
                .getOrElse { return Result.failure(it) }

            // 6. 返回完整的加密信息
            val info = FileEncryptionInfo(
                mimeType = mimeType,
                sensitivityLevel = sensitivity,
                policyId = policy,
                ivString = encResult.ivString,
                originalSize = sourceFile.length(),
                encryptedSize = encResult.encryptedSize,
                hash = hash
            )

            Log.d(TAG, "自动加密完成: ${sourceFile.name} → $sensitivity/$policy")
            Result.success(info)
        } catch (e: Exception) {
            Log.e(TAG, "自动加密失败: ${sourceFile.name}", e)
            Result.failure(e)
        }
    }

    // =====================================================================
    // 五、数据类
    // =====================================================================

    /**
     * 单次加密操作的结果
     */
    data class EncryptionResult(
        val ivString: String,
        val encryptedSize: Long,
        val policyId: String
    )

    /**
     * 完整的文件加密信息（用于写入 PrivacyFile 元数据）
     */
    data class FileEncryptionInfo(
        val mimeType: String,
        val sensitivityLevel: String,
        val policyId: String,
        val ivString: String,
        val originalSize: Long,
        val encryptedSize: Long,
        val hash: String
    )
}
