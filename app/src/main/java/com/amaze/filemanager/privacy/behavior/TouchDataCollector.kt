package com.amaze.filemanager.privacy.behavior

import android.util.Log
import android.view.MotionEvent
import android.view.View

/**
 * 触摸数据采集器
 * 
 * 以"无感"方式采集用户触摸操作数据
 * 将原始 MotionEvent 缓冲为完整的触摸笔画（TouchStroke）
 * 然后通过 TouchFeatureExtractor 提取特征向量
 * 
 * 论文 3.3.2：采集过程在前台操作中以"无感"方式进行，不额外插入测试步骤
 */
class TouchDataCollector {

    companion object {
        private const val TAG = "TouchDataCollector"

        // 点击判定阈值
        private const val CLICK_MAX_DURATION_MS = 200L   // 200ms 以内算点击
        private const val CLICK_MAX_DISTANCE_PX = 30f    // 30px 以内算点击

        // 长按判定阈值
        private const val LONG_PRESS_MIN_DURATION_MS = 500L

        // 缓冲区大小限制
        private const val MAX_BUFFER_SIZE = 100  // 最多缓冲 100 个笔画
    }

    /**
     * 采集到新特征向量时的回调
     */
    interface OnFeatureCollectedListener {
        fun onFeatureCollected(features: DoubleArray)
        fun onStrokeCompleted(stroke: TouchFeatureExtractor.TouchStroke)
    }

    private val featureExtractor = TouchFeatureExtractor()
    private var listener: OnFeatureCollectedListener? = null

    // 当前正在记录的触摸点序列
    private val currentPoints = mutableListOf<TouchFeatureExtractor.TouchPoint>()

    // 已提取的特征向量缓冲区
    private val featureBuffer = mutableListOf<DoubleArray>()

    // 采集开关
    private var isCollecting = false

    /**
     * 设置特征采集回调
     */
    fun setOnFeatureCollectedListener(listener: OnFeatureCollectedListener?) {
        this.listener = listener
    }

    /**
     * 开始采集
     */
    fun startCollecting() {
        isCollecting = true
        featureBuffer.clear()
        Log.d(TAG, "开始采集触摸数据")
    }

    /**
     * 停止采集
     */
    fun stopCollecting() {
        isCollecting = false
        currentPoints.clear()
        Log.d(TAG, "停止采集触摸数据，缓冲区: ${featureBuffer.size} 条特征")
    }

    /**
     * 获取缓冲区中所有已采集的特征向量
     */
    fun getCollectedFeatures(): List<DoubleArray> {
        return featureBuffer.toList()
    }

    /**
     * 清空缓冲区
     */
    fun clearBuffer() {
        featureBuffer.clear()
    }

    /**
     * 获取已采集的特征数量
     */
    fun getCollectedCount(): Int = featureBuffer.size

    /**
     * 创建 OnTouchListener，绑定到需要监听的 View 上
     * 
     * 使用方式：
     * ```
     * val collector = TouchDataCollector()
     * myView.setOnTouchListener(collector.createTouchListener())
     * ```
     */
    fun createTouchListener(): View.OnTouchListener {
        return View.OnTouchListener { _, event ->
            if (isCollecting) {
                processTouchEvent(event)
            }
            false // 返回 false，不消费事件，不影响原有交互
        }
    }

    /**
     * 直接处理 MotionEvent（供 Activity.dispatchTouchEvent 调用）
     * 
     * 使用方式：
     * ```
     * override fun dispatchTouchEvent(event: MotionEvent): Boolean {
     *     collector.onTouchEvent(event)
     *     return super.dispatchTouchEvent(event)
     * }
     * ```
     */
    fun onTouchEvent(event: MotionEvent) {
        if (isCollecting) {
            processTouchEvent(event)
        }
    }

    /**
     * 处理单个触摸事件
     */
    private fun processTouchEvent(event: MotionEvent) {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                // 新的触摸开始，清空当前点序列
                currentPoints.clear()
                addTouchPoint(event)
            }

            MotionEvent.ACTION_MOVE -> {
                addTouchPoint(event)
            }

            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                addTouchPoint(event)
                // 触摸结束，处理完整的笔画
                completeStroke(event)
            }
        }
    }

    /**
     * 记录单个触摸点
     */
    private fun addTouchPoint(event: MotionEvent) {
        val point = TouchFeatureExtractor.TouchPoint(
            x = event.x,
            y = event.y,
            pressure = event.pressure,
            size = event.size,
            timestamp = event.eventTime
        )
        currentPoints.add(point)
    }

    /**
     * 完成一次触摸笔画的处理
     */
    private fun completeStroke(event: MotionEvent) {
        if (currentPoints.size < 3) {
            currentPoints.clear()
            return
        }

        // 判定触摸类型
        val actionType = classifyStrokeType()

        // 构建 TouchStroke
        val stroke = TouchFeatureExtractor.TouchStroke(
            points = currentPoints.toList(),
            actionType = actionType
        )

        // 通知回调
        listener?.onStrokeCompleted(stroke)

        // 提取特征
        val features = featureExtractor.extractFeatures(stroke)
        if (features != null) {
            // 加入缓冲区
            if (featureBuffer.size >= MAX_BUFFER_SIZE) {
                featureBuffer.removeAt(0) // FIFO，移除最旧的
            }
            featureBuffer.add(features)

            // 通知回调
            listener?.onFeatureCollected(features)
        }

        // 清空当前点序列
        currentPoints.clear()
    }

    /**
     * 分类触摸操作类型
     * 0 = 滑动, 1 = 点击, 2 = 长按
     */
    private fun classifyStrokeType(): Int {
        if (currentPoints.size < 2) return 1 // 默认点击

        val first = currentPoints.first()
        val last = currentPoints.last()

        val duration = last.timestamp - first.timestamp
        val dx = last.x - first.x
        val dy = last.y - first.y
        val distance = kotlin.math.sqrt((dx * dx + dy * dy).toDouble()).toFloat()

        return when {
            duration < CLICK_MAX_DURATION_MS && distance < CLICK_MAX_DISTANCE_PX -> 1 // 点击
            duration >= LONG_PRESS_MIN_DURATION_MS && distance < CLICK_MAX_DISTANCE_PX -> 2 // 长按
            else -> 0 // 滑动
        }
    }
}
