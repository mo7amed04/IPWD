package handlers

import (
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mo7amed04/ipwd-platform/backend/models"
	"gorm.io/gorm"
)

type ReportHandler struct {
	DB *gorm.DB
}

func NewReportHandler(db *gorm.DB) *ReportHandler {
	return &ReportHandler{
		DB: db,
	}
}

type ReportRequest struct {
	URL         string `json:"url" binding:"required,url"`
	Category    string `json:"category" binding:"required"`
	Description string `json:"description"`
}

type ReportResponse struct {
	ID      uint   `json:"id"`
	Message string `json:"message"`
}

// SubmitReport - Submit a new report
func (h *ReportHandler) SubmitReport(c *gin.Context) {
	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
		return
	}

	var req ReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Extract domain from URL
	domain := extractDomain(req.URL)
	if domain == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid URL"})
		return
	}

	// Check if user already reported this domain
	var existingReport models.Report
	err := h.DB.Where("user_id = ? AND domain = ?", userID, domain).First(&existingReport).Error
	if err == nil {
		c.JSON(http.StatusConflict, gin.H{
			"error": "You have already reported this domain",
			"report_id": existingReport.ID,
		})
		return
	}

	// Create new report
	report := models.Report{
		UserID:      userID.(uint),
		URL:         req.URL,
		Domain:      domain,
		Category:    req.Category,
		Description: req.Description,
		Status:      "pending",
		ReportDate:  time.Now(),
	}

	if err := h.DB.Create(&report).Error; err != nil {
		log.Printf("Failed to create report: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to submit report"})
		return
	}

	log.Printf("New report submitted: ID=%d, Domain=%s, Category=%s, User=%v",
		report.ID, report.Domain, report.Category, userID)

	c.JSON(http.StatusCreated, ReportResponse{
		ID:      report.ID,
		Message: "Report submitted successfully. Our team will review it shortly.",
	})
}

// GetDomainReports - Get report statistics for a domain (internal use)
func (h *ReportHandler) GetDomainReports(domain string) *models.ReportStatistics {
	var totalReports int64
	var recentReports int64

	// Get total reports
	h.DB.Model(&models.Report{}).Where("domain = ?", domain).Count(&totalReports)

	// Get recent reports (last 30 days)
	thirtyDaysAgo := time.Now().AddDate(0, 0, -30)
	h.DB.Model(&models.Report{}).
		Where("domain = ? AND report_date >= ?", domain, thirtyDaysAgo).
		Count(&recentReports)

	// Get category breakdown
	var categoryReports []struct {
		Category string
		Count    int64
	}
	h.DB.Model(&models.Report{}).
		Select("category, COUNT(*) as count").
		Where("domain = ?", domain).
		Group("category").
		Scan(&categoryReports)

	categories := make(map[string]int)
	for _, cr := range categoryReports {
		categories[cr.Category] = int(cr.Count)
	}

	log.Printf("Domain %s: Total reports=%d, Recent=%d", domain, totalReports, recentReports)

	return &models.ReportStatistics{
		Domain:        domain,
		TotalReports:  int(totalReports),
		RecentReports: int(recentReports),
		Categories:    categories,
	}
}

// extractDomain - Extract domain from URL
func extractDomain(urlStr string) string {
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		return ""
	}
	
	domain := parsedURL.Hostname()
	// Remove www. prefix
	domain = strings.TrimPrefix(domain, "www.")
	
	return domain
}