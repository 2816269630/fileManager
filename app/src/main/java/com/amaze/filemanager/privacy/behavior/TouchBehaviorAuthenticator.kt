package com.amaze.filemanager.privacy.behavior

import android.content.Context
import android.util.Log
import com.amaze.filemanager.privacy.security.KeystoreHelper
import java.io.File
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream

/**
 * 触摸行为认证器
 * 
 * 对外暴露的触摸行为鉴别接口，协调数据采集、特征提取、SVM 推理的完整流程
 * 
 * 功能：
 * - 管理训练流程（首次配置隐私空间时）
 * - 实时行为判别（访问隐私空间时）
 * - 滑动窗口连续判别（防止单次误判）
 * - 模型加密存储与加载
 * - 增量更新（用户行为漂移自适应）
 * 
 * 论文 3.3.2：
 * "当检测到存在访问隐私空间、批量导出、解密高敏感文件等高危操作时，
 *  身份鉴别模块会在用户已通过一次生物认证的前提下，再叠加一次行为特征匹配评分"
 */
class TouchBehaviorAuthenticator(
    private val context: Context
) {

    companion object {
        private const val TAG = "TouchBehaviorAuth"

        // 模型文件名（存储在应用私有目录）
        private const val MODEL_FILE_NAME = "svm_touch_model.enc"
        private const val MODEL_KEY_ALIAS = "svm_model_encryption_key"

        // 判别参数
        private const val SLIDING_WINDOW_SIZE = 5       // 滑动窗口大小
        private const val ANOMALY_THRESHOLD = 0.4       // 置信度低于此值判定为异常
        private const val ANOMALY_COUNT_LIMIT = 3       // 窗口内异常次数达到此值触发保护

        // 训练参数
        private const val TRAINING_SAMPLE_TARGET = 50   // 目标训练样本数
    }

    /**
     * 行为认证结果
     */
    data class AuthResult(
        val isAuthentic: Boolean,           // 是否为机主
        val confidence: Double,             // 置信度 (0.0 ~ 1.0)
        val anomalyCount: Int,              // 窗口内异常次数
        val reason: String                  // 判定原因
    )

    /**
     * 认证状态变化回调
     */
    interface BehaviorAuthListener {
        fun onBehaviorNormal(confidence: Double)
        fun onBehaviorAnomalous(result: AuthResult)
        fun onTrainingProgress(progress: Float)
        fun onTrainingCompleted(success: Boolean)
    }

    private val keystoreHelper = KeystoreHelper(context)
    private val collector = TouchDataCollector()
    private val classifier = SVMClassifier()

    private var listener: BehaviorAuthListener? = null

    // 滑动窗口：存储最近 N 次判别的置信度
    private val confidenceWindow = mutableListOf<Double>()

    // 认证状态
    private var isMonitoring = false
    private var isTrainingMode = false

    // =====================================================================
    // 一、初始化与配置
    // =====================================================================

    /**
     * 初始化认证器
     * 尝试加载已保存的模型
     */
    fun initialize(): Boolean {
        return try {
            val loaded = loadModel()
            if (loaded) {
                Log.d(TAG, "已加载已有 SVM 模型")
            } else {
                Log.d(TAG, "未找到已有模型，需要进行训练")
            }
            loaded
        } catch (e: Exception) {
            Log.e(TAG, "初始化失败", e)
            false
        }
    }

    /**
     * 检查模型是否已就绪
     */
    fun isModelReady(): Boolean = classifier.isModelReady()

    /**
     * 设置认证回调
     */
    fun setListener(listener: BehaviorAuthListener?) {
        this.listener = listener
    }

    /**
     * 获取数据采集器（供 UI 层注册触摸监听）
     */
    fun getCollector(): TouchDataCollector = collector

    // =====================================================================
    // 二、训练模式
    // =====================================================================

    /**
     * 进入训练模式
     * 用户首次配置隐私空间时调用，开始采集训练数据
     */
    fun startTraining() {
        isTrainingMode = true
        collector.clearBuffer()
        collector.startCollecting()

        collector.setOnFeatureCollectedListener(object : TouchDataCollector.OnFeatureCollectedListener {
            override fun onFeatureCollected(features: DoubleArray) {
                val collected = collector.getCollectedCount()
                val progress = collected.toFloat() / TRAINING_SAMPLE_TARGET
                listener?.onTrainingProgress(progress.coerceAtMost(1.0f))

                Log.d(TAG, "训练数据采集: $collected / $TRAINING_SAMPLE_TARGET")

                // 自动完成训练
                if (collected >= TRAINING_SAMPLE_TARGET) {
                    completeTraining()
                }
            }

            override fun onStrokeCompleted(stroke: TouchFeatureExtractor.TouchStroke) {
                // 训练模式下不需要额外处理
            }
        })

        Log.d(TAG, "进入训练模式，目标采集 $TRAINING_SAMPLE_TARGET 个样本")
    }

    /**
     * 手动完成训练（样本数足够时自动调用，也可手动触发）
     */
    fun completeTraining(): Boolean {
        collector.stopCollecting()
        isTrainingMode = false

        val features = collector.getCollectedFeatures()

        if (features.size < SVMClassifier.MIN_TRAINING_SAMPLES) {
            Log.w(TAG, "训练样本不足: ${features.size}")
            listener?.onTrainingCompleted(false)
            return false
        }

        Log.d(TAG, "开始训练 SVM 模型，样本数: ${features.size}")

        val success = classifier.train(features)

        if (success) {
            saveModel()
            Log.d(TAG, "SVM 模型训练并保存成功")
        } else {
            Log.e(TAG, "SVM 模型训练失败")
        }

        listener?.onTrainingCompleted(success)
        collector.clearBuffer()
        return success
    }

    /**
     * 获取当前训练进度
     */
    fun getTrainingProgress(): Float {
        val collected = collector.getCollectedCount()
        return (collected.toFloat() / TRAINING_SAMPLE_TARGET).coerceAtMost(1.0f)
    }

    // =====================================================================
    // 三、监控模式（实时行为判别）
    // =====================================================================

    /**
     * 开始实时行为监控
     * 在隐私空间解锁后调用，持续监控触摸行为
     */
    fun startMonitoring() {
        if (!classifier.isModelReady()) {
            Log.w(TAG, "模型未就绪，无法开始监控")
            return
        }

        isMonitoring = true
        confidenceWindow.clear()
        collector.startCollecting()

        collector.setOnFeatureCollectedListener(object : TouchDataCollector.OnFeatureCollectedListener {
            override fun onFeatureCollected(features: DoubleArray) {
                evaluateBehavior(features)
            }

            override fun onStrokeCompleted(stroke: TouchFeatureExtractor.TouchStroke) {
                // 监控模式下不需要额外处理
            }
        })

        Log.d(TAG, "行为监控已启动")
    }

    /**
     * 停止行为监控
     */
    fun stopMonitoring() {
        isMonitoring = false
        collector.stopCollecting()
        collector.setOnFeatureCollectedListener(null)
        confidenceWindow.clear()
        Log.d(TAG, "行为监控已停止")
    }

    /**
     * 评估单次触摸行为
     */
    private fun evaluateBehavior(features: DoubleArray) {
        val confidence = classifier.confidence(features)

        // 更新滑动窗口
        confidenceWindow.add(confidence)
        if (confidenceWindow.size > SLIDING_WINDOW_SIZE) {
            confidenceWindow.removeAt(0)
        }

        // 判断窗口内的异常情况
        val anomalyCount = confidenceWindow.count { it < ANOMALY_THRESHOLD }

        if (anomalyCount >= ANOMALY_COUNT_LIMIT) {
            // 连续多次异常，触发保护
            val result = AuthResult(
                isAuthentic = false,
                confidence = confidenceWindow.average(),
                anomalyCount = anomalyCount,
                reason = "滑动窗口内 $anomalyCount/${confidenceWindow.size} 次触摸行为异常"
            )
            Log.w(TAG, "行为异常检测触发: ${result.reason}")
            listener?.onBehaviorAnomalous(result)
        } else {
            listener?.onBehaviorNormal(confidence)
        }
    }

    /**
     * 对当前操作进行一次性行为认证（用于高敏感操作前的检查）
     * 
     * @return 认证结果
     */
    fun authenticateCurrentBehavior(): AuthResult {
        if (!classifier.isModelReady()) {
            return AuthResult(
                isAuthentic = true, // 模型未就绪时默认放行
                confidence = 1.0,
                anomalyCount = 0,
                reason = "模型未就绪，跳过行为鉴别"
            )
        }

        if (confidenceWindow.isEmpty()) {
            return AuthResult(
                isAuthentic = true,
                confidence = 1.0,
                anomalyCount = 0,
                reason = "无触摸数据，跳过行为鉴别"
            )
        }

        val avgConfidence = confidenceWindow.average()
        val anomalyCount = confidenceWindow.count { it < ANOMALY_THRESHOLD }
        val isAuthentic = anomalyCount < ANOMALY_COUNT_LIMIT

        return AuthResult(
            isAuthentic = isAuthentic,
            confidence = avgConfidence,
            anomalyCount = anomalyCount,
            reason = if (isAuthentic) {
                "行为特征匹配，置信度 ${String.format("%.1f", avgConfidence * 100)}%"
            } else {
                "行为特征异常，$anomalyCount/${confidenceWindow.size} 次低置信度操作"
            }
        )
    }

    // =====================================================================
    // 四、增量更新
    // =====================================================================

    /**
     * 用近期的正常触摸数据更新模型
     * 应在确认机主身份后定期调用，使模型适应行为漂移
     */
    fun updateModelWithRecentData(): Boolean {
        val recentFeatures = collector.getCollectedFeatures()

        if (recentFeatures.size < 10) {
            Log.d(TAG, "近期数据不足，跳过模型更新")
            return false
        }

        // 只用高置信度的样本更新（确保是机主的数据）
        val highConfidenceSamples = recentFeatures.filter { features ->
            classifier.confidence(features) > 0.6
        }

        if (highConfidenceSamples.size < 5) {
            Log.d(TAG, "高置信度样本不足，跳过模型更新")
            return false
        }

        val success = classifier.addSamples(highConfidenceSamples, retrain = true)
        if (success) {
            saveModel()
            Log.d(TAG, "模型增量更新成功，使用 ${highConfidenceSamples.size} 个新样本")
        }

        collector.clearBuffer()
        return success
    }

    // =====================================================================
    // 五、模型持久化（加密存储）
    // =====================================================================

    /**
     * 保存模型到加密文件
     */
    private fun saveModel() {
        try {
            val modelJson = classifier.serializeModel()
            val modelFile = File(context.filesDir, MODEL_FILE_NAME)

            // 确保加密密钥存在
            keystoreHelper.generateDerivedKey(MODEL_KEY_ALIAS, "svm_model")

            // 获取加密 Cipher
            val cipher = keystoreHelper.getCipherForEncryption(MODEL_KEY_ALIAS).getOrElse {
                Log.e(TAG, "获取加密 Cipher 失败，明文保存模型")
                modelFile.writeText(modelJson)
                return
            }

            // 保存 IV（解密时需要）
            val iv = cipher.iv
            val ivFile = File(context.filesDir, "${MODEL_FILE_NAME}.iv")
            ivFile.writeBytes(iv)

            // 加密写入
            CipherOutputStream(modelFile.outputStream(), cipher).use { cos ->
                cos.write(modelJson.toByteArray(Charsets.UTF_8))
            }

            Log.d(TAG, "SVM 模型已加密保存")
        } catch (e: Exception) {
            Log.e(TAG, "保存模型失败", e)
        }
    }

    /**
     * 从加密文件加载模型
     */
    private fun loadModel(): Boolean {
        return try {
            val modelFile = File(context.filesDir, MODEL_FILE_NAME)
            val ivFile = File(context.filesDir, "${MODEL_FILE_NAME}.iv")

            if (!modelFile.exists()) {
                Log.d(TAG, "模型文件不存在")
                return false
            }

            val modelJson: String

            if (ivFile.exists()) {
                // 加密模型：读取 IV 并解密
                val iv = ivFile.readBytes()
                val cipher = keystoreHelper.getCipherForDecryption(MODEL_KEY_ALIAS, iv).getOrElse {
                    Log.e(TAG, "获取解密 Cipher 失败，尝试明文读取")
                    modelFile.readText()
                    return false
                }

                modelJson = CipherInputStream(modelFile.inputStream(), cipher).use { cis ->
                    cis.readBytes().toString(Charsets.UTF_8)
                }
            } else {
                // 可能是明文保存的旧模型
                modelJson = modelFile.readText()
            }

            classifier.deserializeModel(modelJson)
        } catch (e: Exception) {
            Log.e(TAG, "加载模型失败", e)
            false
        }
    }

    /**
     * 删除已保存的模型（重新训练前调用）
     */
    fun deleteModel() {
        try {
            File(context.filesDir, MODEL_FILE_NAME).delete()
            File(context.filesDir, "${MODEL_FILE_NAME}.iv").delete()
            Log.d(TAG, "模型文件已删除")
        } catch (e: Exception) {
            Log.e(TAG, "删除模型文件失败", e)
        }
    }

    // =====================================================================
    // 六、资源清理
    // =====================================================================

    /**
     * 释放资源
     */
    fun cleanup() {
        stopMonitoring()
        collector.clearBuffer()
        listener = null
        Log.d(TAG, "触摸行为认证器资源已释放")
    }
}
