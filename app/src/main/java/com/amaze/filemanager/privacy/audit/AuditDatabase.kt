package com.amaze.filemanager.privacy.audit

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

/**
 * 审计日志独立数据库
 * 
 * 与隐私空间数据库（PrivacyDatabase）分离，确保：
 * - 审计日志不会因隐私空间操作被意外清除
 * - 可独立进行日志滚动和清理
 * - 降低单数据库的并发写入压力
 */
@Database(
    entities = [AuditLogEntry::class],
    version = 1,
    exportSchema = true
)
abstract class AuditDatabase : RoomDatabase() {

    abstract fun auditLogDao(): AuditLogDao

    companion object {
        private const val DATABASE_NAME = "audit_logs.db"

        @Volatile
        private var instance: AuditDatabase? = null

        fun getDatabase(context: Context): AuditDatabase =
            instance ?: synchronized(this) {
                instance ?: buildDatabase(context).also { instance = it }
            }

        private fun buildDatabase(context: Context): AuditDatabase {
            return Room.databaseBuilder(
                context.applicationContext,
                AuditDatabase::class.java,
                DATABASE_NAME
            )
                .enableMultiInstanceInvalidation()
                .build()
        }
    }
}
