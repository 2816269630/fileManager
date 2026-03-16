package com.amaze.filemanager.privacy.behavior

import android.util.Log
import kotlin.math.*

/**
 * 触摸行为特征提取器
 * 
 * 从原始触摸事件数据中提取行为学特征向量
 * 特征经过归一化处理后供 SVM 分类器使用
 * 
 * 论文 3.3.2：采集滑动轨迹、点击间隔、按压力度、接触面积等特征
 */
class TouchFeatureExtractor {

    companion object {
        private const val TAG = "TouchFeatureExtractor"

        // 特征向量维度
        const val FEATURE_DIMENSION = 12

        // 特征索引常量
        const val IDX_VELOCITY_MEAN = 0       // 平均滑动速度
        const val IDX_VELOCITY_STD = 1        // 滑动速度标准差
        const val IDX_PRESSURE_MEAN = 2       // 平均按压力度
        const val IDX_PRESSURE_STD = 3        // 按压力度标准差
        const val IDX_SIZE_MEAN = 4           // 平均接触面积
        const val IDX_CURVATURE = 5           // 轨迹曲率
        const val IDX_DIRECTION_ANGLE = 6     // 主方向角（弧度）
        const val IDX_DURATION = 7            // 触摸持续时间（归一化）
        const val IDX_DISPLACEMENT_X = 8      // 水平位移（归一化）
        const val IDX_DISPLACEMENT_Y = 9      // 垂直位移（归一化）
        const val IDX_STROKE_LENGTH = 10      // 轨迹总长度（归一化）
        const val IDX_PAUSE_RATIO = 11        // 停顿比例

        // 归一化参数（基于典型手机屏幕和使用场景的经验值）
        private const val MAX_VELOCITY = 5000.0    // 像素/秒
        private const val MAX_DURATION = 3000.0    // 毫秒
        private const val MAX_DISPLACEMENT = 2000.0 // 像素
        private const val MAX_STROKE_LENGTH = 5000.0 // 像素
    }

    /**
     * 单个触摸点的原始数据
     */
    data class TouchPoint(
        val x: Float,
        val y: Float,
        val pressure: Float,
        val size: Float,
        val timestamp: Long
    )

    /**
     * 一次完整触摸操作（从按下到抬起）的原始数据
     */
    data class TouchStroke(
        val points: List<TouchPoint>,
        val actionType: Int  // 0=滑动, 1=点击, 2=长按
    )

    /**
     * 从一次触摸操作中提取特征向量
     * 
     * @param stroke 一次完整的触摸操作数据
     * @return 归一化的特征向量（维度 = FEATURE_DIMENSION），如果数据不足返回 null
     */
    fun extractFeatures(stroke: TouchStroke): DoubleArray? {
        val points = stroke.points
        if (points.size < 3) {
            Log.d(TAG, "触摸点数不足，跳过特征提取")
            return null
        }

        return try {
            val features = DoubleArray(FEATURE_DIMENSION)

            // 1. 速度特征
            val velocities = computeVelocities(points)
            features[IDX_VELOCITY_MEAN] = normalize(mean(velocities), MAX_VELOCITY)
            features[IDX_VELOCITY_STD] = normalize(standardDeviation(velocities), MAX_VELOCITY / 2)

            // 2. 压力特征
            val pressures = points.map { it.pressure.toDouble() }
            features[IDX_PRESSURE_MEAN] = mean(pressures).coerceIn(0.0, 1.0)
            features[IDX_PRESSURE_STD] = standardDeviation(pressures).coerceIn(0.0, 0.5)

            // 3. 接触面积
            val sizes = points.map { it.size.toDouble() }
            features[IDX_SIZE_MEAN] = mean(sizes).coerceIn(0.0, 1.0)

            // 4. 轨迹曲率
            features[IDX_CURVATURE] = computeCurvature(points).coerceIn(0.0, 1.0)

            // 5. 主方向角
            val angle = computeDirectionAngle(points)
            features[IDX_DIRECTION_ANGLE] = normalize(angle, 2 * PI)

            // 6. 持续时间
            val duration = (points.last().timestamp - points.first().timestamp).toDouble()
            features[IDX_DURATION] = normalize(duration, MAX_DURATION)

            // 7. 位移
            val dx = (points.last().x - points.first().x).toDouble()
            val dy = (points.last().y - points.first().y).toDouble()
            features[IDX_DISPLACEMENT_X] = normalize(abs(dx), MAX_DISPLACEMENT)
            features[IDX_DISPLACEMENT_Y] = normalize(abs(dy), MAX_DISPLACEMENT)

            // 8. 轨迹总长度
            val strokeLength = computeStrokeLength(points)
            features[IDX_STROKE_LENGTH] = normalize(strokeLength, MAX_STROKE_LENGTH)

            // 9. 停顿比例（速度接近 0 的时间占比）
            features[IDX_PAUSE_RATIO] = computePauseRatio(velocities)

            features
        } catch (e: Exception) {
            Log.e(TAG, "特征提取失败", e)
            null
        }
    }

    /**
     * 从多次触摸操作中提取聚合特征向量
     * 用于训练时批量处理
     */
    fun extractFeaturesFromStrokes(strokes: List<TouchStroke>): List<DoubleArray> {
        return strokes.mapNotNull { extractFeatures(it) }
    }

    // =====================================================================
    // 计算辅助方法
    // =====================================================================

    /**
     * 计算相邻触摸点之间的瞬时速度（像素/秒）
     */
    private fun computeVelocities(points: List<TouchPoint>): List<Double> {
        val velocities = mutableListOf<Double>()
        for (i in 1 until points.size) {
            val dx = (points[i].x - points[i - 1].x).toDouble()
            val dy = (points[i].y - points[i - 1].y).toDouble()
            val dt = (points[i].timestamp - points[i - 1].timestamp).toDouble()

            if (dt > 0) {
                val distance = sqrt(dx * dx + dy * dy)
                velocities.add(distance / dt * 1000.0) // 转换为像素/秒
            }
        }
        return velocities
    }

    /**
     * 计算轨迹曲率
     * 使用轨迹总长度与起终点直线距离的比值
     * 直线 → 接近 0，弯曲 → 接近 1
     */
    private fun computeCurvature(points: List<TouchPoint>): Double {
        val strokeLength = computeStrokeLength(points)
        if (strokeLength < 1.0) return 0.0

        val dx = (points.last().x - points.first().x).toDouble()
        val dy = (points.last().y - points.first().y).toDouble()
        val directDistance = sqrt(dx * dx + dy * dy)

        if (directDistance < 1.0) return 1.0 // 原地画圈

        // 曲率 = 1 - (直线距离 / 轨迹长度)
        return (1.0 - directDistance / strokeLength).coerceIn(0.0, 1.0)
    }

    /**
     * 计算轨迹主方向角（弧度，0 ~ 2π）
     */
    private fun computeDirectionAngle(points: List<TouchPoint>): Double {
        val dx = (points.last().x - points.first().x).toDouble()
        val dy = (points.last().y - points.first().y).toDouble()
        val angle = atan2(dy, dx) // -π ~ π
        return if (angle < 0) angle + 2 * PI else angle
    }

    /**
     * 计算轨迹总长度（像素）
     */
    private fun computeStrokeLength(points: List<TouchPoint>): Double {
        var length = 0.0
        for (i in 1 until points.size) {
            val dx = (points[i].x - points[i - 1].x).toDouble()
            val dy = (points[i].y - points[i - 1].y).toDouble()
            length += sqrt(dx * dx + dy * dy)
        }
        return length
    }

    /**
     * 计算停顿比例（速度低于阈值的采样点占比）
     */
    private fun computePauseRatio(velocities: List<Double>): Double {
        if (velocities.isEmpty()) return 0.0
        val pauseThreshold = 50.0 // 50 像素/秒以下视为停顿
        val pauseCount = velocities.count { it < pauseThreshold }
        return pauseCount.toDouble() / velocities.size
    }

    // =====================================================================
    // 数学工具方法
    // =====================================================================

    private fun mean(values: List<Double>): Double {
        if (values.isEmpty()) return 0.0
        return values.sum() / values.size
    }

    private fun standardDeviation(values: List<Double>): Double {
        if (values.size < 2) return 0.0
        val avg = mean(values)
        val variance = values.sumOf { (it - avg).pow(2) } / (values.size - 1)
        return sqrt(variance)
    }

    private fun normalize(value: Double, maxValue: Double): Double {
        return (value / maxValue).coerceIn(0.0, 1.0)
    }
}
