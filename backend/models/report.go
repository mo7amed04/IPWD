package models

import (
	"time"
)

type Report struct {
	ID          uint      `json:"id" gorm:"primaryKey"`
	UserID      uint      `json:"user_id" gorm:"index;not null"`
	URL         string    `json:"url" gorm:"type:text;not null"`
	Domain      string    `json:"domain" gorm:"index;not null"` // Extract domain for easy lookup
	Category    string    `json:"category"`                      // phishing, malware, scam, etc.
	Description string    `json:"description" gorm:"type:text"`
	Status      string    `json:"status" gorm:"default:'pending'"` // pending, verified, false_positive
	ReportDate  time.Time `json:"report_date" gorm:"autoCreateTime"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	// Relationship
	User User `json:"user,omitempty" gorm:"foreignKey:UserID"`
}

// ReportStatistics - Aggregated report data for a domain
type ReportStatistics struct {
	Domain       string `json:"domain"`
	TotalReports int    `json:"total_reports"`
	RecentReports int   `json:"recent_reports"` // Last 30 days
	Categories   map[string]int `json:"categories"`
}