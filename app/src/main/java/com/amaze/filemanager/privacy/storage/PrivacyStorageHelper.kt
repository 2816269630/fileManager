package com.amaze.filemanager.privacy.storage

import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.documentfile.provider.DocumentFile
import com.amaze.filemanager.privacy.core.PrivacyFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.InputStream
import java.io.OutputStream

/**
 * 隐私容器存储辅助类
 * 处理隐私空间中的文件读写操作
 * 支持与Android分区存储（SAF）的兼容
 */
class PrivacyStorageHelper(private val context: Context) {
    
    companion object {
        private const val TAG = "PrivacyStorageHelper"
        
        // 文件分块大小（用于加解密时流式处理）
        const val BLOCK_SIZE = 1024 * 1024 // 1MB
    }
    
    /**
     * 写入文件到隐私容器
     * @param sourceInputStream 源文件输入流
     * @param containerPath 容器目录路径
     * @param fileName 要保存的文件名
     * @param totalSize 文件总大小
     * @return 保存后的文件对象或错误
     */
    suspend fun writeFileToContainer(
        sourceInputStream: InputStream,
        containerPath: String,
        fileName: String,
        totalSize: Long
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            val destination = File(containerPath, fileName)
            
            // 确保目录存在
            destination.parentFile?.mkdirs()
            
            // 创建输出流
            destination.outputStream().use { outputStream ->
                sourceInputStream.use { inputStream ->
                    val buffer = ByteArray(BLOCK_SIZE)
                    var bytesRead: Int
                    var totalRead = 0L
                    
                    while (inputStream.read(buffer).also { bytesRead = it } != -1) {
                        outputStream.write(buffer, 0, bytesRead)
                        totalRead += bytesRead
                        
                        // 可选：发送进度回调
                        Log.d(TAG, "文件写入进度: ${totalRead}/${totalSize}")
                    }
                }
            }
            
            Log.d(TAG, "文件写入完成: ${destination.absolutePath}")
            Result.success(destination)
        } catch (e: Exception) {
            Log.e(TAG, "写入文件到容器失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 从隐私容器中读取文件
     * @param containerPath 容器内文件的加密路径
     * @return 文件输入流或错误
     */
    suspend fun readFileFromContainer(containerPath: String): Result<InputStream> =
        withContext(Dispatchers.IO) {
            try {
                val file = File(containerPath)
                if (!file.exists() || !file.isFile) {
                    return@withContext Result.failure(
                        IllegalArgumentException("文件不存在或不是有效文件: $containerPath")
                    )
                }
                
                val inputStream = file.inputStream()
                Log.d(TAG, "从容器读取文件: $containerPath")
                Result.success(inputStream)
            } catch (e: Exception) {
                Log.e(TAG, "读取容器文件失败", e)
                Result.failure(e)
            }
        }
    
    /**
     * 删除容器中的文件
     */
    suspend fun deleteFileFromContainer(containerPath: String): Result<Boolean> =
        withContext(Dispatchers.IO) {
            try {
                val file = File(containerPath)
                val deleted = file.delete()
                
                if (deleted) {
                    Log.d(TAG, "容器文件已删除: $containerPath")
                    Result.success(true)
                } else {
                    Log.w(TAG, "容器文件删除失败: $containerPath")
                    Result.failure(Exception("无法删除文件"))
                }
            } catch (e: Exception) {
                Log.e(TAG, "删除容器文件异常", e)
                Result.failure(e)
            }
        }
    
    /**
     * 获取容器中的文件大小
     */
    suspend fun getFileSize(containerPath: String): Result<Long> =
        withContext(Dispatchers.IO) {
            try {
                val file = File(containerPath)
                if (!file.exists()) {
                    return@withContext Result.failure(Exception("文件不存在"))
                }
                
                val size = file.length()
                Log.d(TAG, "获取文件大小: $containerPath = $size")
                Result.success(size)
            } catch (e: Exception) {
                Log.e(TAG, "获取文件大小失败", e)
                Result.failure(e)
            }
        }
    
    /**
     * 创建容器子目录
     */
    suspend fun createSubDirectory(
        containerPath: String,
        dirName: String
    ): Result<File> = withContext(Dispatchers.IO) {
        try {
            val newDir = File(containerPath, dirName)
            val created = newDir.mkdirs()
            
            if (created) {
                Log.d(TAG, "子目录创建成功: ${newDir.absolutePath}")
                Result.success(newDir)
            } else if (newDir.exists() && newDir.isDirectory) {
                Log.d(TAG, "子目录已存在: ${newDir.absolutePath}")
                Result.success(newDir)
            } else {
                Result.failure(Exception("无法创建目录"))
            }
        } catch (e: Exception) {
            Log.e(TAG, "创建子目录失败", e)
            Result.failure(e)
        }
    }
    
    /**
     * 列出容器中的所有文件
     */
    suspend fun listFilesInContainer(containerPath: String): Result<List<File>> =
        withContext(Dispatchers.IO) {
            try {
                val containerDir = File(containerPath)
                
                if (!containerDir.exists() || !containerDir.isDirectory) {
                    return@withContext Result.failure(
                        IllegalArgumentException("容器目录不存在")
                    )
                }
                
                val files = containerDir.listFiles()?.toList() ?: emptyList()
                Log.d(TAG, "容器中文件数: ${files.size}")
                Result.success(files)
            } catch (e: Exception) {
                Log.e(TAG, "列出容器文件失败", e)
                Result.failure(e)
            }
        }
    
    /**
     * 获取容器的总大小
     */
    suspend fun getContainerSize(containerPath: String): Result<Long> =
        withContext(Dispatchers.IO) {
            try {
                val containerDir = File(containerPath)
                
                if (!containerDir.exists() || !containerDir.isDirectory) {
                    return@withContext Result.failure(Exception("容器不存在"))
                }
                
                var totalSize = 0L
                containerDir.walkTopDown().forEach { file ->
                    if (file.isFile) {
                        totalSize += file.length()
                    }
                }
                
                Log.d(TAG, "容器总大小: $totalSize 字节")
                Result.success(totalSize)
            } catch (e: Exception) {
                Log.e(TAG, "计算容器大小失败", e)
                Result.failure(e)
            }
        }
    
    /**
     * 导出文件到外部存储
     * 对于隐私文件，导出时应保留加密状态或在获得用户授权后才解密
     */
    suspend fun exportFileToExternal(
        containerFilePath: String,
        exportDestination: Uri,
        privacyFile: PrivacyFile
    ): Result<Uri> = withContext(Dispatchers.IO) {
        try {
            val sourceFile = File(containerFilePath)
            
            if (!sourceFile.exists()) {
                return@withContext Result.failure(Exception("源文件不存在"))
            }
            
            // 通过DocumentFile处理分区存储的导出
            val destDoc = DocumentFile.fromTreeUri(context, exportDestination)
                ?: return@withContext Result.failure(Exception("无效的目标路径"))
            
            // 创建目标文件
            val exportedDoc = destDoc.createFile(privacyFile.mimeType, privacyFile.originalPath)
                ?: return@withContext Result.failure(Exception("无法创建目标文件"))
            
            // 复制文件内容
            context.contentResolver.openOutputStream(exportedDoc.uri)?.use { outputStream ->
                sourceFile.inputStream().use { inputStream ->
                    inputStream.copyTo(outputStream, BLOCK_SIZE)
                }
            }
            
            Log.d(TAG, "文件导出成功: ${exportedDoc.uri}")
            Result.success(exportedDoc.uri)
        } catch (e: Exception) {
            Log.e(TAG, "导出文件失败", e)
            Result.failure(e)
        }
    }
}
