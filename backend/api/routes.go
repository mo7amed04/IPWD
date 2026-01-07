package routes

import (
	"os"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/mo7amed04/ipwd-platform/backend/api/handlers"
	"github.com/mo7amed04/ipwd-platform/backend/middleware"
	"gorm.io/gorm"
)

func SetupRoutes(router *gin.Engine, db *gorm.DB) {
	// CORS middleware
	router.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:3000"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
	}))

	// Initialize handlers
	jwtSecret := os.Getenv("JWT_SECRET")
	authHandler := handlers.NewAuthHandler(db, jwtSecret)
	scanHandler := handlers.NewScanHandler(db)
    historyHandler := handlers.NewHistoryHandler(db)
	reportHandler := handlers.NewReportHandler(db)
	publicAPIHandler := handlers.NewPublicAPIHandler(db)

	// Public routes
	api := router.Group("/api")
	{
		// Authentication
		api.POST("/auth/register", authHandler.Register)
		api.POST("/auth/login", authHandler.Login)
	}

	// Protected routes
	protected := api.Group("")
	protected.Use(middleware.AuthMiddleware(jwtSecret))
	{
		protected.POST("/scan", scanHandler.ScanURL)

		// History routes
		protected.GET("/history", historyHandler.GetHistory)
		protected.GET("/history/:id", historyHandler.GetScanByID)
		protected.GET("/stats", historyHandler.GetStats)

		// Report routes
		protected.POST("/reports", reportHandler.SubmitReport)

		// Account deletion
		protected.DELETE("/auth/delete", authHandler.DeleteAccount)
	}

	// Public API routes (NO AUTHENTICATION REQUIRED)
	publicAPI := router.Group("/api/public")
	{
		// Simple endpoint - returns only is_phishing: true/false
		publicAPI.POST("/check", publicAPIHandler.CheckURL)
	}
}
