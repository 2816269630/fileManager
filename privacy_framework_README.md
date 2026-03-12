# 隐私空间基础框架集成指南

## 📋 项目结构

已为AmazeFileManager创建了完整的隐私保护模块，包含以下结构：

```
com/amaze/filemanager/privacy/
├── core/                              # 核心管理层
│   ├── PrivacyContainer.kt            # 隐私容器数据模型
│   ├── PrivacyFile.kt                 # 隐私文件元数据
│   ├── PrivacySession.kt              # 认证会话模型
│   └── PrivacySpaceManager.kt         # 隐私空间总管理器（核心入口）
│
├── storage/                           # 存储管理层
│   ├── PrivacyStorageHelper.kt        # 文件I/O操作
│   └── PathMapper.kt                  # 路径映射与加密
│
├── database/                          # 数据持久化层
│   ├── PrivacyDatabase.kt             # Room数据库配置
│   ├── PrivacyDaos.kt                 # 数据访问对象（DAO）
│   ├── PrivacyContainerDao            # 容器数据操作
│   ├── PrivacyFileDao                 # 文件数据操作
│   └── PrivacySessionDao              # 会话数据操作
│
├── security/                          # 安全与认证层
│   ├── KeystoreHelper.kt              # Android Keystore密钥管理
│   ├── AuthenticationManager.kt       # BiometricPrompt生物认证
│   └── SessionManager.kt              # 会话生命周期管理
│
├── encryption/                        # 加密层（基础框架）
│   └── EncryptionManager.kt           # 加密/解密流管理
│
└── PrivacySpaceInitializer.kt         # 系统初始化入口
```

## 🚀 快速开始

### 1. 在应用启动时初始化

在 `AppConfig.kt` 或 `MainActivity.onCreate()` 中调用：

```kotlin
import com.amaze.filemanager.privacy.PrivacySpaceInitializer
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch

class AppConfig : Application() {
    override fun onCreate() {
        super.onCreate()
        
        // 初始化隐私空间系统
        val initializer = PrivacySpaceInitializer(this)
        GlobalScope.launch {
            val result = initializer.initialize()
            result.onSuccess {
                Log.d("AppConfig", "隐私空间初始化成功")
            }
            result.onFailure { error ->
                Log.e("AppConfig", "隐私空间初始化失败", error)
            }
        }
    }
}
```

### 2. 使用生物认证解锁隐私空间

```kotlin
import com.amaze.filemanager.privacy.PrivacySpaceInitializer
import com.amaze.filemanager.privacy.security.AuthenticationManager

// 在Activity中使用
val initializer = PrivacySpaceInitializer(context)
val authManager = initializer.getAuthenticationManager(this)

authManager.authenticate(
    title = "解锁隐私空间",
    subtitle = "请进行身份验证",
    description = "使用指纹或面部识别",
    callback = object : AuthenticationManager.BiometricAuthCallback {
        override fun onAuthenticationSucceeded() {
            // 认证成功，创建会话
            val sessionManager = initializer.getSessionManager()
            sessionManager?.createSession(
                sessionId = "session_${System.nanoTime()}",
                authMethod = "BIOMETRIC"
            )
        }
        
        override fun onAuthenticationFailed() {
            Log.w("Auth", "认证失败")
        }
        
        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
            Log.e("Auth", "认证错误: $errString")
        }
    }
)
```

### 3. 检查会话有效性

```kotlin
val sessionManager = initializer.getSessionManager()

if (sessionManager?.isSessionValid() == true) {
    Log.d("Session", "会话有效，可访问隐私空间")
    
    // 获取会话剩余时间
    val remaining = sessionManager.getSessionRemainingTime()
    Log.d("Session", "会话剩余时间: ${remaining}ms")
} else {
    Log.d("Session", "会话已过期或不存在")
}
```

### 4. 添加文件到隐私空间

```kotlin
import com.amaze.filemanager.privacy.core.PrivacyFile
import kotlinx.coroutines.launch

val privacyManager = initializer.getPrivacySpaceManager()

GlobalScope.launch {
    val container = privacyManager?.currentContainer ?: return@launch
    
    val privacyFile = PrivacyFile(
        containerId = container.id,
        originalPath = "/storage/emulated/0/Pictures/photo.jpg",
        encryptedPath = "container_123/a1b2c3d4.jpg",
        mimeType = "image/jpeg",
        originalSize = 2048576L,
        encryptedSize = 2048576L,
        sensitivityLevel = PrivacyFile.SENSITIVITY_S3,
        encryptionPolicyId = PrivacyFile.POLICY_FULL_ENCRYPT,
        encryptionIv = "base64_encoded_iv",
        uploadedAt = System.currentTimeMillis(),
        lastAccessedAt = System.currentTimeMillis(),
        modifiedAt = System.currentTimeMillis()
    )
    
    privacyManager.addFileToContainer(privacyFile)
        .onSuccess { fileId ->
            Log.d("Privacy", "文件添加成功: $fileId")
        }
        .onFailure { error ->
            Log.e("Privacy", "文件添加失败", error)
        }
}
```

## 🔐 核心特性

### ✅ 已实现的功能

1. **隐私容器管理**
   - 独立加密容器创建与维护
   - 容器生命周期管理（创建、激活、锁定）
   - 文件元数据存储

2. **密钥管理（Android Keystore）**
   - 硬件级密钥生成与存储（TEE/SE）
   - 不可导出密钥（防止提取）
   - 主密钥 + 派生密钥的两层架构

3. **生物认证集成**
   - BiometricPrompt统一认证框架
   - 支持指纹、面部识别
   - 降级处理（设备凭据）

4. **会话管理**
   - 认证后的会话创建与维护
   - 会话过期机制
   - 加密会话数据存储

5. **存储管理**
   - 文件流式读写
   - 分块处理（支持大文件）
   - 容器内文件列表操作

6. **数据库存储**
   - Room数据库集成
   - 容器、文件、会话数据持久化
   - 完整的DAO操作层

## 📥 依赖项已添加

在 `build.gradle` 中自动添加：
- ✅ `androidx.security:security-crypto:1.1.0-alpha06` - 加密SharedPreferences

## 📝 权限已添加

在 `AndroidManifest.xml` 中已添加：
- ✅ `android.permission.USE_BIOMETRIC` - 生物认证权限
- ✅ `android.permission.USE_FINGERPRINT` - 指纹权限
- ✅ 其他已有权限保持不变

## ⚠️ 注意事项

1. **初始化时机**：
   - 建议在应用启动时就进行初始化
   - 使用 `GlobalScope.launch` 或 `lifecycleScope.launch` 确保异步执行

2. **会话管理**：
   - 用户认证成功后必须调用 `SessionManager.createSession()` 创建会话
   - 会话默认有效期为30分钟，可自定义
   - 用户锁定隐私空间时调用 `SessionManager.clearSession()` 清空会话

3. **错误处理**：
   - 所有操作都返回 `Result<T>` 类型，需正确处理成功与失败情况
   - 检查生物认证可用性（`AuthenticationManager.isBiometricAvailable()`）

4. **资源清理**：
   - 应用关闭时调用 `PrivacySpaceInitializer.cleanup()`

## 🔄 后续扩展计划

本框架为隐私保护奠定了坚实基础，后续可扩展：

### Phase 2: 差异化加密策略
- [ ] 文件类型识别（MIME Type + 魔数）
- [ ] 敏感度评分模型
- [ ] 差异化AES加密（全文件、头部、分块）
- [ ] 加密性能优化

### Phase 3: 触摸行为识别
- [ ] SVM模型训练
- [ ] 触摸特征采集
- [ ] 实时行为判别

### Phase 4: 操作审计
- [ ] 日志记录与加密
- [ ] 日志查询界面
- [ ] 审计数据可视化

### Phase 5: UI集成
- [ ] 隐私空间界面
- [ ] 文件迁移UI
- [ ] 设置面板

## 🐛 故障排除

### 问题1: 编译错误 - 找不到生物认证权限
**解决**：确认 `AndroidManifest.xml` 中有 `USE_BIOMETRIC` 权限

### 问题2: 初始化失败 - Keystore异常
**解决**：检查是否在主线程调用初始化，建议使用协程

### 问题3: 会话立即过期
**解决**：确认系统时间正确，检查 `SESSION_VALIDITY_MILLIS` 配置

## 📚 相关参考

- [Android Keystore](https://developer.android.com/training/articles/keystore)
- [BiometricPrompt API](https://developer.android.com/training/biometric)
- [Room数据库](https://developer.android.com/training/data-storage/room)
- [EncryptedSharedPreferences](https://developer.android.com/reference/androidx/security/crypto/EncryptedSharedPreferences)

---

**创建日期**：2026年3月12日  
**模块状态**：✅ 隐私空间基础框架 v1.0
