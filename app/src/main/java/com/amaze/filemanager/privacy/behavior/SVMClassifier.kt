package com.amaze.filemanager.privacy.behavior

import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.*

/**
 * One-Class SVM 分类器（纯 Kotlin 实现）
 * 
 * 使用 RBF（径向基函数）核的 One-Class SVM
 * 仅需机主的正样本即可训练，无需攻击者样本
 * 
 * 核心原理：
 * - 在高维特征空间中找到一个超球面，尽可能紧凑地包围所有训练样本
 * - 推理时计算新样本到球心的距离，超出边界判定为异常
 * 
 * 论文 3.3.2：基于 SVM 的触摸行为特征鉴别
 */
class SVMClassifier {

    companion object {
        private const val TAG = "SVMClassifier"

        // 默认超参数
        private const val DEFAULT_GAMMA = 0.5       // RBF 核的宽度参数
        private const val DEFAULT_NU = 0.1          // 异常样本比例上限（10%）
        private const val DEFAULT_THRESHOLD = 0.0   // 初始判别阈值

        // 训练约束
        const val MIN_TRAINING_SAMPLES = 20   // 最少训练样本数
        const val MAX_TRAINING_SAMPLES = 500  // 最多保留样本数
    }

    // 模型参数
    private var supportVectors: List<DoubleArray> = emptyList()
    private var alphas: DoubleArray = doubleArrayOf()
    private var rho: Double = 0.0   // 判别偏置
    private var gamma: Double = DEFAULT_GAMMA
    private var nu: Double = DEFAULT_NU
    private var threshold: Double = DEFAULT_THRESHOLD

    // 训练数据的统计量（用于归一化校验）
    private var featureMeans: DoubleArray = doubleArrayOf()
    private var featureStds: DoubleArray = doubleArrayOf()

    // 模型状态
    private var isTrained: Boolean = false

    /**
     * 检查模型是否已训练
     */
    fun isModelReady(): Boolean = isTrained

    // =====================================================================
    // 一、训练
    // =====================================================================

    /**
     * 训练 One-Class SVM 模型
     * 
     * 使用简化的 SMO（Sequential Minimal Optimization）算法
     * 
     * @param trainingData 训练样本（每个元素是一个特征向量）
     * @param gammaParam RBF 核宽度（越大边界越紧，越容易过拟合）
     * @param nuParam 异常比例上限
     * @return 是否训练成功
     */
    fun train(
        trainingData: List<DoubleArray>,
        gammaParam: Double = DEFAULT_GAMMA,
        nuParam: Double = DEFAULT_NU
    ): Boolean {
        if (trainingData.size < MIN_TRAINING_SAMPLES) {
            Log.w(TAG, "训练样本不足: ${trainingData.size} < $MIN_TRAINING_SAMPLES")
            return false
        }

        return try {
            gamma = gammaParam
            nu = nuParam

            val data = if (trainingData.size > MAX_TRAINING_SAMPLES) {
                trainingData.shuffled().take(MAX_TRAINING_SAMPLES)
            } else {
                trainingData
            }

            Log.d(TAG, "开始训练 One-Class SVM: ${data.size} 样本, gamma=$gamma, nu=$nu")

            // 1. 计算训练数据统计量
            computeStatistics(data)

            // 2. 计算核矩阵
            val kernelMatrix = computeKernelMatrix(data)

            // 3. 求解对偶问题（简化 SMO）
            solveOneClassSVM(data, kernelMatrix)

            isTrained = true
            Log.d(TAG, "SVM 训练完成: ${supportVectors.size} 个支持向量, rho=$rho")
            true
        } catch (e: Exception) {
            Log.e(TAG, "SVM 训练失败", e)
            isTrained = false
            false
        }
    }

    /**
     * 计算训练数据的均值和标准差
     */
    private fun computeStatistics(data: List<DoubleArray>) {
        val dim = data.first().size
        featureMeans = DoubleArray(dim)
        featureStds = DoubleArray(dim)

        // 计算均值
        for (sample in data) {
            for (j in 0 until dim) {
                featureMeans[j] += sample[j]
            }
        }
        for (j in 0 until dim) {
            featureMeans[j] = featureMeans[j] / data.size
        }

        // 计算标准差
        for (sample in data) {
            for (j in 0 until dim) {
                featureStds[j] += (sample[j] - featureMeans[j]).pow(2)
            }
        }
        for (j in 0 until dim) {
            featureStds[j] = sqrt(featureStds[j] / (data.size - 1))
            if (featureStds[j] < 1e-8) featureStds[j] = 1.0 // 防止除零
        }
    }

    /**
     * 计算 RBF 核矩阵
     * K(x, y) = exp(-gamma * ||x - y||²)
     */
    private fun computeKernelMatrix(data: List<DoubleArray>): Array<DoubleArray> {
        val n = data.size
        val matrix = Array(n) { DoubleArray(n) }

        for (i in 0 until n) {
            for (j in i until n) {
                val value = rbfKernel(data[i], data[j])
                matrix[i][j] = value
                matrix[j][i] = value
            }
        }

        return matrix
    }

    /**
     * RBF 核函数
     */
    private fun rbfKernel(x: DoubleArray, y: DoubleArray): Double {
        var squaredDist = 0.0
        for (i in x.indices) {
            val diff = x[i] - y[i]
            squaredDist += diff * diff
        }
        return exp(-gamma * squaredDist)
    }

    /**
     * 求解 One-Class SVM 对偶问题
     * 
     * 简化的 SMO 算法：
     * 目标：最小化 0.5 * Σ_i Σ_j α_i α_j K(x_i, x_j)
     * 约束：0 ≤ α_i ≤ 1/(n*ν), Σ α_i = 1
     */
    private fun solveOneClassSVM(
        data: List<DoubleArray>,
        kernelMatrix: Array<DoubleArray>
    ) {
        val n = data.size
        val upperBound = 1.0 / (n * nu)

        // 初始化 alpha：均匀分布
        val alpha = DoubleArray(n) { 1.0 / n }

        // SMO 迭代
        val maxIterations = 1000
        val tolerance = 1e-4

        for (iter in 0 until maxIterations) {
            var maxChange = 0.0

            for (i in 0 until n) {
                // 计算梯度
                var gradient = 0.0
                for (j in 0 until n) {
                    gradient += alpha[j] * kernelMatrix[i][j]
                }

                // 更新 alpha_i
                val oldAlpha = alpha[i]
                var newAlpha = oldAlpha - 0.01 * gradient // 学习率 0.01

                // 投影到约束区间
                newAlpha = newAlpha.coerceIn(0.0, upperBound)
                alpha[i] = newAlpha

                maxChange = maxOf(maxChange, abs(newAlpha - oldAlpha))
            }

            // 归一化使 Σ α_i = 1
            val sum = alpha.sum()
            if (sum > 0) {
                for (i in 0 until n) {
                    alpha[i] = alpha[i] / sum
                }
            }

            // 收敛检查
            if (maxChange < tolerance) {
                Log.d(TAG, "SMO 在第 $iter 轮收敛")
                break
            }
        }

        // 提取支持向量（alpha > 0 的样本）
        val svIndices = mutableListOf<Int>()
        val svAlphas = mutableListOf<Double>()

        for (i in 0 until n) {
            if (alpha[i] > 1e-6) {
                svIndices.add(i)
                svAlphas.add(alpha[i])
            }
        }

        supportVectors = svIndices.map { data[it].clone() }
        alphas = svAlphas.toDoubleArray()

        // 计算 rho（判别偏置）
        // 使用支持向量的平均决策值
        var rhoSum = 0.0
        for (idx in svIndices) {
            var decision = 0.0
            for (j in 0 until n) {
                decision += alpha[j] * kernelMatrix[idx][j]
            }
            rhoSum += decision
        }
        rho = if (svIndices.isNotEmpty()) rhoSum / svIndices.size else 0.0

        // 根据训练数据设置阈值
        calibrateThreshold(data)
    }

    /**
     * 校准判别阈值
     * 使用训练数据的决策分数分布来设置阈值
     * 保证 (1-nu) 比例的训练样本被正确分类
     */
    private fun calibrateThreshold(trainingData: List<DoubleArray>) {
        val scores = trainingData.map { score(it) }.sorted()

        // 取第 nu 百分位的分数作为阈值
        val cutoffIndex = (scores.size * nu).toInt().coerceIn(0, scores.size - 1)
        threshold = scores[cutoffIndex]

        Log.d(TAG, "阈值校准完成: threshold=$threshold, 分数范围=[${scores.first()}, ${scores.last()}]")
    }

    // =====================================================================
    // 二、推理
    // =====================================================================

    /**
     * 计算样本的决策分数
     * 分数越高越像机主，越低越异常
     * 
     * @param features 特征向量
     * @return 决策分数
     */
    fun score(features: DoubleArray): Double {
        if (!isTrained || supportVectors.isEmpty()) return 0.0

        var decision = 0.0
        for (i in supportVectors.indices) {
            decision += alphas[i] * rbfKernel(supportVectors[i], features)
        }
        return decision - rho
    }

    /**
     * 判别样本是否为机主
     * 
     * @param features 特征向量
     * @return true = 像机主，false = 异常
     */
    fun predict(features: DoubleArray): Boolean {
        val decisionScore = score(features)
        return decisionScore >= threshold
    }

    /**
     * 获取判别置信度（0.0 ~ 1.0）
     * 
     * @param features 特征向量
     * @return 置信度，越接近 1.0 越确定是机主
     */
    fun confidence(features: DoubleArray): Double {
        if (!isTrained) return 0.0

        val decisionScore = score(features)

        // 使用 sigmoid 函数将分数映射到 [0, 1]
        val normalized = 1.0 / (1.0 + exp(-(decisionScore - threshold) * 5.0))
        return normalized.coerceIn(0.0, 1.0)
    }

    // =====================================================================
    // 三、增量更新
    // =====================================================================

    /**
     * 增量添加新的正样本（机主的新触摸数据）
     * 用于模型随时间自适应更新
     * 
     * @param newSamples 新的特征向量
     * @param retrain 是否立即重新训练
     */
    fun addSamples(newSamples: List<DoubleArray>, retrain: Boolean = true): Boolean {
        if (newSamples.isEmpty()) return false

        // 合并旧支持向量和新样本
        val allData = supportVectors.toMutableList()
        allData.addAll(newSamples)

        // 限制样本总数
        val trimmedData = if (allData.size > MAX_TRAINING_SAMPLES) {
            allData.takeLast(MAX_TRAINING_SAMPLES)
        } else {
            allData
        }

        return if (retrain && trimmedData.size >= MIN_TRAINING_SAMPLES) {
            train(trimmedData, gamma, nu)
        } else {
            Log.d(TAG, "样本已缓存，等待重新训练 (${trimmedData.size} 样本)")
            false
        }
    }

    // =====================================================================
    // 四、模型序列化（用于加密存储）
    // =====================================================================

    /**
     * 将模型参数序列化为 JSON 字符串
     */
    fun serializeModel(): String {
        val json = JSONObject()

        json.put("gamma", gamma)
        json.put("nu", nu)
        json.put("rho", rho)
        json.put("threshold", threshold)
        json.put("isTrained", isTrained)

        // 支持向量
        val svArray = JSONArray()
        for (sv in supportVectors) {
            val svJson = JSONArray()
            sv.forEach { svJson.put(it) }
            svArray.put(svJson)
        }
        json.put("supportVectors", svArray)

        // Alpha 系数
        val alphaArray = JSONArray()
        alphas.forEach { alphaArray.put(it) }
        json.put("alphas", alphaArray)

        // 统计量
        val meansArray = JSONArray()
        featureMeans.forEach { meansArray.put(it) }
        json.put("featureMeans", meansArray)

        val stdsArray = JSONArray()
        featureStds.forEach { stdsArray.put(it) }
        json.put("featureStds", stdsArray)

        return json.toString()
    }

    /**
     * 从 JSON 字符串反序列化模型参数
     */
    fun deserializeModel(jsonString: String): Boolean {
        return try {
            val json = JSONObject(jsonString)

            gamma = json.getDouble("gamma")
            nu = json.getDouble("nu")
            rho = json.getDouble("rho")
            threshold = json.getDouble("threshold")
            isTrained = json.getBoolean("isTrained")

            // 支持向量
            val svArray = json.getJSONArray("supportVectors")
            val svList = mutableListOf<DoubleArray>()
            for (i in 0 until svArray.length()) {
                val svJson = svArray.getJSONArray(i)
                val sv = DoubleArray(svJson.length()) { svJson.getDouble(it) }
                svList.add(sv)
            }
            supportVectors = svList

            // Alpha 系数
            val alphaArray = json.getJSONArray("alphas")
            alphas = DoubleArray(alphaArray.length()) { alphaArray.getDouble(it) }

            // 统计量
            val meansArray = json.getJSONArray("featureMeans")
            featureMeans = DoubleArray(meansArray.length()) { meansArray.getDouble(it) }

            val stdsArray = json.getJSONArray("featureStds")
            featureStds = DoubleArray(stdsArray.length()) { stdsArray.getDouble(it) }

            Log.d(TAG, "模型反序列化成功: ${supportVectors.size} 个支持向量")
            true
        } catch (e: Exception) {
            Log.e(TAG, "模型反序列化失败", e)
            false
        }
    }
}
