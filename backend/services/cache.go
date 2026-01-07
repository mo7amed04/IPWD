package services

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/mo7amed04/ipwd-platform/backend/models"
	"gorm.io/gorm"
)

type CacheService struct {
	db                *gorm.DB
	enabled           bool
	durationHours     int
	requireAllSources bool
	requireNoWarnings bool
}

// CachedResult represents a cached scan result with metadata
type CachedResult struct {
	Result   *models.Result
	CacheAge time.Duration
}

// NewCacheService creates a new cache service with configuration from environment
func NewCacheService(db *gorm.DB) *CacheService {
	// Read cache configuration from environment variables
	enabled := os.Getenv("ENABLE_SCAN_CACHE") == "true"

	durationHours := 24 // default 24 hours
	if envDuration := os.Getenv("CACHE_DURATION_HOURS"); envDuration != "" {
		if parsed, err := strconv.Atoi(envDuration); err == nil && parsed > 0 {
			durationHours = parsed
		}
	}

	requireAllSources := os.Getenv("CACHE_REQUIRE_ALL_SOURCES") != "false" // default true
	requireNoWarnings := os.Getenv("CACHE_REQUIRE_NO_WARNINGS") != "false" // default true

	service := &CacheService{
		db:                db,
		enabled:           enabled,
		durationHours:     durationHours,
		requireAllSources: requireAllSources,
		requireNoWarnings: requireNoWarnings,
	}

	log.Printf("Cache Service Initialized: Enabled=%v, Duration=%dh, RequireAllSources=%v, RequireNoWarnings=%v",
		enabled, durationHours, requireAllSources, requireNoWarnings)

	return service
}

// FindCachedResult searches for a valid cached scan for the given URL
func (cs *CacheService) FindCachedResult(url string) (*CachedResult, bool) {
	if !cs.enabled {
		log.Printf("Cache: Disabled, skipping lookup for URL: %s", url)
		return nil, false
	}

	log.Printf("Cache: Searching for URL: %s", url)

	// Calculate cutoff time
	cutoffTime := time.Now().Add(-time.Duration(cs.durationHours) * time.Hour)
	log.Printf("Cache: Looking for scans newer than %s (within last %dh)",
		cutoffTime.Format("2006-01-02 15:04:05"), cs.durationHours)

	// Find most recent scan for this URL (from any user)
	var result models.Result
	if err := cs.db.Where("url = ? AND scan_date >= ?", url, cutoffTime).
		Order("scan_date DESC").
		First(&result).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			log.Printf("Cache: MISS - No cached scan found")
		} else {
			log.Printf("Cache: Database error: %v", err)
		}
		return nil, false
	}

	log.Printf("Cache: Found candidate scan (ID: %d, Date: %s)",
		result.ID, result.ScanDate.Format("2006-01-02 15:04:05"))

	// Validate the scan meets our requirements
	if !cs.validateResult(&result) {
		log.Printf("Cache: Scan doesn't meet validation requirements")
		return nil, false
	}

	cacheAge := time.Since(result.ScanDate)
	log.Printf("Cache: HIT ✓ - Valid scan found! Age: %v", cacheAge)

	return &CachedResult{
		Result:   &result,
		CacheAge: cacheAge,
	}, true
}

// validateResult checks if a cached result meets the requirements
func (cs *CacheService) validateResult(result *models.Result) bool {
	// Check if all sources are required
	if cs.requireAllSources {
		hasVT := result.VTTotalScans > 0
		hasURLScan := result.URLScanDomain != ""
		hasML := result.MLConfidence > 0
		hasDomain := result.DomainAge > 0 || result.DomainTrustScore > 0

		if !hasVT {
			log.Printf("Cache: Validation FAILED - Missing VirusTotal data")
			return false
		}
		if !hasURLScan {
			log.Printf("Cache: Validation FAILED - Missing URLScan data")
			return false
		}
		if !hasML {
			log.Printf("Cache: Validation FAILED - Missing ML prediction data")
			return false
		}
		if !hasDomain {
			log.Printf("Cache: Validation FAILED - Missing Domain info data")
			return false
		}

		log.Printf("Cache: All sources present ✓ (VT:%v, URLScan:%v, ML:%v, Domain:%v)",
			hasVT, hasURLScan, hasML, hasDomain)
	}

	// Check if scan must have no warnings
	if cs.requireNoWarnings {
		if result.ServiceWarnings != "" && result.ServiceWarnings != "null" && result.ServiceWarnings != "[]" {
			var warnings []interface{}
			if err := json.Unmarshal([]byte(result.ServiceWarnings), &warnings); err == nil {
				if len(warnings) > 0 {
					log.Printf("Cache: Validation FAILED - Scan has %d service warnings", len(warnings))
					return false
				}
			}
		}
		log.Printf("Cache: No service warnings ✓")
	}

	log.Printf("Cache: Validation PASSED ✓")
	return true
}

// CreateUserResultFromCache creates a new scan record for a user from cached data
// This preserves the ORIGINAL scan_date to show when the scan was actually performed
func (cs *CacheService) CreateUserResultFromCache(userID uint, cachedResult *models.Result) (*models.Result, error) {
	log.Printf("Cache: Creating new scan record for user %d from cached data (ID: %d)", userID, cachedResult.ID)

	userResult := models.Result{
		UserID:         userID,
		URL:            cachedResult.URL,
		IsPhishing:     cachedResult.IsPhishing,
		Confidence:     cachedResult.Confidence,
		RiskLevel:      cachedResult.RiskLevel,
		FinalVerdict:   cachedResult.FinalVerdict,
		SafetyScore:    cachedResult.SafetyScore,
		Recommendation: cachedResult.Recommendation,
		KeyFindings:    cachedResult.KeyFindings,

		// VirusTotal data
		VTMalicious:  cachedResult.VTMalicious,
		VTSuspicious: cachedResult.VTSuspicious,
		VTHarmless:   cachedResult.VTHarmless,
		VTUndetected: cachedResult.VTUndetected,
		VTTotalScans: cachedResult.VTTotalScans,

		// URLScan data
		URLScanDomain:       cachedResult.URLScanDomain,
		URLScanIP:           cachedResult.URLScanIP,
		URLScanCountry:      cachedResult.URLScanCountry,
		URLScanServer:       cachedResult.URLScanServer,
		URLScanPageTitle:    cachedResult.URLScanPageTitle,
		URLScanMalicious:    cachedResult.URLScanMalicious,
		URLScanMaliciousReq: cachedResult.URLScanMaliciousReq,
		URLScanTotalReq:     cachedResult.URLScanTotalReq,
		URLScanScore:        cachedResult.URLScanScore,

		// Community Reports
		ReportDomain:        cachedResult.ReportDomain,
		ReportTotalReports:  cachedResult.ReportTotalReports,
		ReportRecentReports: cachedResult.ReportRecentReports,

		// ML Model
		MLIsPhishing: cachedResult.MLIsPhishing,
		MLConfidence: cachedResult.MLConfidence,
		MLSafetyScore: cachedResult.MLSafetyScore,

		// Domain Info
		DomainAge:         cachedResult.DomainAge,
		DomainRegistrar:   cachedResult.DomainRegistrar,
		DomainCreatedDate: cachedResult.DomainCreatedDate,
		DomainExpiresDate: cachedResult.DomainExpiresDate,
		DomainRegistrant:  cachedResult.DomainRegistrant,
		DomainCountry:     cachedResult.DomainCountry,
		DomainTrustScore:  cachedResult.DomainTrustScore,

		// SSL Certificate
		SSLValid:        cachedResult.SSLValid,
		SSLIssuer:       cachedResult.SSLIssuer,
		SSLCommonName:   cachedResult.SSLCommonName,
		SSLValidFrom:    cachedResult.SSLValidFrom,
		SSLValidTo:      cachedResult.SSLValidTo,
		SSLExpiryDays:   cachedResult.SSLExpiryDays,
		SSLIsExpired:    cachedResult.SSLIsExpired,
		SSLIsSelfSigned: cachedResult.SSLIsSelfSigned,
		SSLIsWildcard:   cachedResult.SSLIsWildcard,

		// Risk Indicators & Warnings
		DomainRiskIndicators: cachedResult.DomainRiskIndicators,
		ServiceWarnings:      cachedResult.ServiceWarnings,

		// CRITICAL: Use original scan date, NOT current time
		// This ensures the user sees when the scan was actually performed
		ScanDate: cachedResult.ScanDate,
	}

	// Save to database
	if err := cs.db.Create(&userResult).Error; err != nil {
		log.Printf("Cache: ERROR - Failed to create user scan record: %v", err)
		return nil, err
	}

	log.Printf("Cache: SUCCESS - Created scan record (ID: %d) for user %d with original date %s",
		userResult.ID, userID, userResult.ScanDate.Format("2006-01-02 15:04:05"))

	return &userResult, nil
}

// FormatCacheAge formats the cache age duration into a human-readable string
func (cs *CacheService) FormatCacheAge(age time.Duration) string {
	hours := int(age.Hours())
	minutes := int(age.Minutes()) % 60

	if hours > 0 {
		return fmt.Sprintf("%dh %dm ago", hours, minutes)
	}
	return fmt.Sprintf("%dm ago", minutes)
}

// IsEnabled returns whether caching is enabled
func (cs *CacheService) IsEnabled() bool {
	return cs.enabled
}

// GetDurationHours returns the cache duration in hours
func (cs *CacheService) GetDurationHours() int {
	return cs.durationHours
}

// GetConfig returns the cache configuration for logging
func (cs *CacheService) GetConfig() string {
	return fmt.Sprintf("Enabled=%v, Duration=%dh, RequireAll=%v, NoWarnings=%v",
		cs.enabled, cs.durationHours, cs.requireAllSources, cs.requireNoWarnings)
}
