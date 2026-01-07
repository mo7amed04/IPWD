package main

import (
	"log"
	"github.com/gin-gonic/gin"
    "github.com/joho/godotenv"
	"github.com/mo7amed04/ipwd-platform/backend/api"
    "github.com/mo7amed04/ipwd-platform/backend/database"
	"github.com/mo7amed04/ipwd-platform/backend/config"
)

func main() {
    // Setup logging
	logFile := config.SetupLogging()
	defer logFile.Close()

    // Load environment variables
    if err := godotenv.Load(); err != nil {
        log.Println("No .env file found")
    }
    
    // Load configuration
    cfg := config.LoadConfig()

    // Initialize database
    db := database.InitDB(cfg.DatabasePath)

    // Setup router
    router := gin.Default()

    // Setup routes
    routes.SetupRoutes(router, db)

    // Start server
    log.Printf("Server starting on port %s", cfg.Port)
    if err := router.Run(":" + cfg.Port); err != nil {
        log.Fatal("Failed to start server:", err)
    }
}
