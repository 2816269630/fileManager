package com.amaze.filemanager.privacy.database

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import com.amaze.filemanager.privacy.core.PrivacyContainer
import com.amaze.filemanager.privacy.core.PrivacyFile
import com.amaze.filemanager.privacy.core.PrivacySession

/**
 * 隐私空间 Room 数据库
 * 存储隐私容器、文件元数据和会话信息
 */
@Database(
    entities = [
        PrivacyContainer::class,
        PrivacyFile::class,
        PrivacySession::class
    ],
    version = 1,
    exportSchema = true
)
abstract class PrivacyDatabase : RoomDatabase() {
    
    abstract fun privacyContainerDao(): PrivacyContainerDao
    abstract fun privacyFileDao(): PrivacyFileDao
    abstract fun privacySessionDao(): PrivacySessionDao
    
    companion object {
        private const val DATABASE_NAME = "privacy_space.db"
        
        @Volatile
        private var instance: PrivacyDatabase? = null
        
        fun getDatabase(context: Context): PrivacyDatabase =
            instance ?: synchronized(this) {
                instance ?: buildDatabase(context).also { instance = it }
            }
        
        private fun buildDatabase(context: Context): PrivacyDatabase {
            return Room.databaseBuilder(
                context.applicationContext,
                PrivacyDatabase::class.java,
                DATABASE_NAME
            )
                .enableMultiInstanceInvalidation()
                .build()
        }
    }
}
