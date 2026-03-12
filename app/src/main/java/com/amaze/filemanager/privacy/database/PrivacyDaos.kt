package com.amaze.filemanager.privacy.database

import androidx.lifecycle.LiveData
import androidx.room.*
import com.amaze.filemanager.privacy.core.PrivacyContainer
import com.amaze.filemanager.privacy.core.PrivacyFile
import com.amaze.filemanager.privacy.core.PrivacySession

/**
 * 隐私容器数据访问对象 (DAO)
 */
@Dao
interface PrivacyContainerDao {
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(container: PrivacyContainer): Long
    
    @Update
    suspend fun update(container: PrivacyContainer)
    
    @Delete
    suspend fun delete(container: PrivacyContainer)
    
    @Query("SELECT * FROM privacy_containers WHERE id = :id")
    suspend fun getContainerById(id: Long): PrivacyContainer?
    
    @Query("SELECT * FROM privacy_containers LIMIT 1")
    suspend fun getFirstContainer(): PrivacyContainer?
    
    @Query("SELECT * FROM privacy_containers")
    fun getAllContainers(): LiveData<List<PrivacyContainer>>
    
    @Query("SELECT COUNT(*) FROM privacy_containers")
    suspend fun getContainerCount(): Int
    
    @Query("SELECT * FROM privacy_containers WHERE status = :status")
    fun getContainersByStatus(status: String): LiveData<List<PrivacyContainer>>
}

/**
 * 隐私文件数据访问对象 (DAO)
 */
@Dao
interface PrivacyFileDao {
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(file: PrivacyFile): Long
    
    @Update
    suspend fun update(file: PrivacyFile)
    
    @Delete
    suspend fun delete(file: PrivacyFile)
    
    @Query("SELECT * FROM privacy_files WHERE id = :id")
    suspend fun getFileById(id: Long): PrivacyFile?
    
    @Query("SELECT * FROM privacy_files WHERE containerId = :containerId AND isDeleted = 0")
    fun getFilesByContainerId(containerId: Long): LiveData<List<PrivacyFile>>
    
    @Query("SELECT * FROM privacy_files WHERE originalPath = :originalPath AND isDeleted = 0")
    suspend fun getFileByOriginalPath(originalPath: String): PrivacyFile?
    
    @Query("SELECT * FROM privacy_files WHERE encryptedPath = :encryptedPath AND isDeleted = 0")
    suspend fun getFileByEncryptedPath(encryptedPath: String): PrivacyFile?
    
    @Query("SELECT COUNT(*) FROM privacy_files WHERE containerId = :containerId AND isDeleted = 0")
    suspend fun getFileCountInContainer(containerId: Long): Int
    
    @Query("SELECT SUM(encryptedSize) FROM privacy_files WHERE containerId = :containerId AND isDeleted = 0")
    suspend fun getTotalSizeInContainer(containerId: Long): Long?
    
    @Query("SELECT * FROM privacy_files WHERE containerId = :containerId AND sensitivityLevel = :sensitivityLevel AND isDeleted = 0")
    fun getFilesWithSensitivityLevel(
        containerId: Long,
        sensitivityLevel: String
    ): LiveData<List<PrivacyFile>>
    
    @Query("UPDATE privacy_files SET isDeleted = 1 WHERE id = :id")
    suspend fun softDelete(id: Long)
    
    @Query("SELECT * FROM privacy_files WHERE hash = :hash AND containerId = :containerId AND isDeleted = 0 LIMIT 1")
    suspend fun findDuplicateByHash(hash: String, containerId: Long): PrivacyFile?
}

/**
 * 隐私会话数据访问对象 (DAO)
 */
@Dao
interface PrivacySessionDao {
    
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(session: PrivacySession)
    
    @Update
    suspend fun update(session: PrivacySession)
    
    @Delete
    suspend fun delete(session: PrivacySession)
    
    @Query("SELECT * FROM privacy_sessions WHERE sessionId = :sessionId")
    suspend fun getSessionById(sessionId: String): PrivacySession?
    
    @Query("SELECT * FROM privacy_sessions WHERE containerId = :containerId AND isValid = 1")
    suspend fun getValidSessionByContainerId(containerId: Long): PrivacySession?
    
    @Query("SELECT * FROM privacy_sessions WHERE containerId = :containerId")
    fun getAllSessionsForContainer(containerId: Long): LiveData<List<PrivacySession>>
    
    @Query("UPDATE privacy_sessions SET isValid = 0 WHERE expiresAt < :currentTime")
    suspend fun expireSessions(currentTime: Long)
    
    @Query("DELETE FROM privacy_sessions WHERE isValid = 0 AND expiresAt < :expiryThreshold")
    suspend fun deleteExpiredSessions(expiryThreshold: Long)
}
