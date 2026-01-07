package models

import (
	"time"
)

type Result struct {
	ID     uint   `json:"id" gorm:"primaryKey"`
	UserID uint   `json:"user_id" gorm:"index;not null"`
	URL    string `json:"url" gorm:"type:text;not null"`

	// Overall Results
	IsPhishing bool    `json:"is_phishing"`
	Confidence float64 `json:"confidence"`
	RiskLevel  string  `json:"risk_level"`

	// Combined Analysis (stored as JSON)
	FinalVerdict   string `json:"final_verdict"`
	SafetyScore    int    `json:"safety_score"`
	Recommendation string `json:"recommendation" gorm:"type:text"`
	KeyFindings    string `json:"key_findings" gorm:"type:text"`

	// VirusTotal Stats (stored as JSON)
	VTMalicious  int `json:"vt_malicious"`
	VTSuspicious int `json:"vt_suspicious"`
	VTHarmless   int `json:"vt_harmless"`
	VTUndetected int `json:"vt_undetected"`
	VTTotalScans int `json:"vt_total_scans"`

	// URLScan Stats
	URLScanDomain       string `json:"urlscan_domain"`
	URLScanIP           string `json:"urlscan_ip"`
	URLScanCountry      string `json:"urlscan_country"`
	URLScanServer       string `json:"urlscan_server"`
	URLScanPageTitle    string `json:"urlscan_page_title"`
	URLScanMalicious    bool   `json:"urlscan_malicious"`
	URLScanMaliciousReq int    `json:"urlscan_malicious_requests"`
	URLScanTotalReq     int    `json:"urlscan_total_requests"`
	URLScanScore        int    `json:"urlscan_score"`

	// Community Reports
	ReportDomain        string `json:"report_domain"`
	ReportTotalReports  int    `json:"report_total_reports"`
	ReportRecentReports int    `json:"report_recent_reports"`

	// ML Model Results
	MLIsPhishing  bool    `json:"ml_is_phishing"`
	MLConfidence  float64 `json:"ml_confidence"`
	MLSafetyScore int     `json:"ml_safety_score"`

	// Domain Information - WHOIS
	DomainAge         int    `json:"domain_age"`
	DomainRegistrar   string `json:"domain_registrar"`
	DomainCreatedDate string `json:"domain_created_date"`
	DomainExpiresDate string `json:"domain_expires_date"`
	DomainRegistrant  string `json:"domain_registrant"`
	DomainCountry     string `json:"domain_country"`
	DomainTrustScore  int    `json:"domain_trust_score"`

	// SSL Certificate Information
	SSLValid        bool   `json:"ssl_valid"`
	SSLIssuer       string `json:"ssl_issuer"`
	SSLCommonName   string `json:"ssl_common_name"`
	SSLValidFrom    string `json:"ssl_valid_from"`
	SSLValidTo      string `json:"ssl_valid_to"`
	SSLExpiryDays   int    `json:"ssl_expiry_days"`
	SSLIsExpired    bool   `json:"ssl_is_expired"`
	SSLIsSelfSigned bool   `json:"ssl_is_self_signed"`
	SSLIsWildcard   bool   `json:"ssl_is_wildcard"`

	// Risk Indicators (stored as JSON string)
	DomainRiskIndicators string `json:"domain_risk_indicators" gorm:"type:text"`

	// Service Warnings (stored as JSON string)
	ServiceWarnings string `json:"service_warnings" gorm:"type:text"`

	ScanDate  time.Time `json:"scan_date" gorm:"autoCreateTime"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
