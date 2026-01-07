package database

import (
    "log"
    "gorm.io/driver/sqlite"
    "gorm.io/gorm"
    "github.com/mo7amed04/ipwd-platform/backend/models"
)

func InitDB(dbPath string) *gorm.DB {
    db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
    if err != nil {
        log.Fatal("Failed to connect to database:", err)
    }
    
    // Auto migrate schemas
    if err := db.AutoMigrate(
        &models.User{},
        &models.Result{},
        &models.Report{},
    ); err != nil {
        log.Fatal("Failed to migrate database:", err)
    }
    
    log.Println("Database connected and migrated successfully")
    return db
}