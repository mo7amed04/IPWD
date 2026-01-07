package handlers

import (
	"log"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mo7amed04/ipwd-platform/backend/models"
	"gorm.io/gorm"
)

type HistoryHandler struct {
	DB *gorm.DB
}

func NewHistoryHandler(db *gorm.DB) *HistoryHandler {
	return &HistoryHandler{
		DB: db,
	}
}

// GetHistory - Get user's scan history
func (h *HistoryHandler) GetHistory(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	var scans []models.Result
	if err := h.DB.Where("user_id = ?", userID).
		Order("scan_date DESC").
		Limit(100).
		Find(&scans).Error; err != nil {
		log.Printf("Failed to fetch history: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to fetch history"})
		return
	}

	log.Printf("Fetched %d scan records for user %v", len(scans), userID)

	c.JSON(http.StatusOK, gin.H{
		"history": scans,
		"total":   len(scans),
	})
}

// GetScanByID - Get detailed scan result by ID
func (h *HistoryHandler) GetScanByID(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	scanID := c.Param("id")

	var scan models.Result
	if err := h.DB.Where("id = ? AND user_id = ?", scanID, userID).First(&scan).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "scan not found"})
			return
		}
		log.Printf("Failed to fetch scan: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to fetch scan"})
		return
	}

	log.Printf("Fetched scan record ID %s for user %v", scanID, userID)

	c.JSON(http.StatusOK, scan)
}

// GetStats - Get user's statistics
func (h *HistoryHandler) GetStats(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	var totalScans int64
	var phishingDetected int64

	h.DB.Model(&models.Result{}).Where("user_id = ?", userID).Count(&totalScans)
	h.DB.Model(&models.Result{}).Where("user_id = ? AND is_phishing = ?", userID, true).Count(&phishingDetected)

	safeURLs := totalScans - phishingDetected
	detectionRate := 0.0
	if totalScans > 0 {
		detectionRate = (float64(phishingDetected) / float64(totalScans)) * 100
	}

	log.Printf("Stats for user %v: Total=%d, Phishing=%d, Safe=%d, Rate=%.2f%%",
		userID, totalScans, phishingDetected, safeURLs, detectionRate)

	c.JSON(http.StatusOK, gin.H{
		"total_scans":       totalScans,
		"phishing_detected": phishingDetected,
		"safe_urls":         safeURLs,
		"detection_rate":    detectionRate,
	})
}