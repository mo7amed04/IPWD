package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mo7amed04/ipwd-platform/backend/models"
	"github.com/mo7amed04/ipwd-platform/backend/services"
	"gorm.io/gorm"
)

type ScanHandler struct {
	DB                *gorm.DB
	vtService         *services.VirusTotalService
	urlscanService    *services.URLScanService
	openAIService     *services.OpenAIService
	mlModelService    *services.MLModelService
	domainInfoService *services.DomainInfoService
	reportHandler     *ReportHandler
	cacheService      *services.CacheService
}

type ScanRequest struct {
	URL string `json:"url" binding:"required,url"`
}

type ServiceWarning struct {
	Service     string `json:"service"`
	Type        string `json:"type"`
	Message     string `json:"message"`
	UserMessage string `json:"user_message"`
}

type ScanResponse struct {
	URL              string                     `json:"url"`
	IsPhishing       bool                       `json:"is_phishing"`
	Confidence       float64                    `json:"confidence"`
	RiskLevel        string                     `json:"risk_level"`
	VirusTotalStats  *services.VTResult         `json:"virustotal_stats,omitempty"`
	URLScanStats     *services.URLScanResult    `json:"urlscan_stats,omitempty"`
	CombinedAnalysis *services.CombinedAnalysis `json:"combined_analysis,omitempty"`
	ReportStats      *models.ReportStatistics   `json:"report_stats,omitempty"`
	MLPrediction     *services.MLPrediction     `json:"ml_prediction,omitempty"`
	DomainInfo       *services.DomainInfo       `json:"domain_info,omitempty"`
	Warnings         []ServiceWarning           `json:"warnings,omitempty"`
	IsCached         bool                       `json:"is_cached"`
	CacheAge         string                     `json:"cache_age,omitempty"`
}

func NewScanHandler(db *gorm.DB) *ScanHandler {
	vtAPIKey := os.Getenv("VIRUSTOTAL_API_KEY")
	urlscanAPIKey := os.Getenv("URLSCAN_API_KEY")
	openAIKey := os.Getenv("OPENAI_API_KEY")
	mlServiceURL := os.Getenv("ML_SERVICE_URL")
	whoisAPIKey := os.Getenv("WHOIS_API_KEY")

	return &ScanHandler{
		DB:                db,
		vtService:         services.NewVirusTotalService(vtAPIKey),
		urlscanService:    services.NewURLScanService(urlscanAPIKey),
		openAIService:     services.NewOpenAIService(openAIKey),
		mlModelService:    services.NewMLModelService(mlServiceURL),
		domainInfoService: services.NewDomainInfoService(whoisAPIKey),
		reportHandler:     NewReportHandler(db),
		cacheService:      services.NewCacheService(db),
	}
}

func (h *ScanHandler) ScanURL(c *gin.Context) {
	var req ScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Get user ID from context
	userID, exists := c.Get("user_id")
	if !exists {
		userID = uint(0)
	}

	// validate URL format
	if err := services.ValidateURL(req.URL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Message})
		return
	}

	// ===== CHECK CACHE FIRST =====
	if cachedResult, found := h.cacheService.FindCachedResult(req.URL); found {
		log.Printf("Cache HIT: Using cached scan from %s",
			cachedResult.Result.ScanDate.Format("2006-01-02 15:04:05"))

		// For logged-in users: Create new record in their history with original scan date
		if userID.(uint) > 0 {
			userResult, err := h.cacheService.CreateUserResultFromCache(userID.(uint), cachedResult.Result)
			if err != nil {
				log.Printf("Failed to create user record from cache: %v", err)
				// Continue with fresh scan if cache creation fails
			} else {
				// Build response from cached data
				response := h.buildResponseFromResult(userResult, true, cachedResult.CacheAge)
				c.JSON(http.StatusOK, response)
				return
			}
		} else {
			// For anonymous users: Return cached data directly
			response := h.buildResponseFromResult(cachedResult.Result, true, cachedResult.CacheAge)
			c.JSON(http.StatusOK, response)
			return
		}
	}

	log.Printf("Cache MISS: Performing fresh scan")

	// ===== PERFORM FRESH SCAN =====
	// Extract domain and check for reports
	domain := extractDomain(req.URL)
	var reportStats *models.ReportStatistics
	if domain != "" {
		reportStats = h.reportHandler.GetDomainReports(domain)
		if reportStats.TotalReports > 0 {
			log.Printf("Found %d community reports for domain: %s", reportStats.TotalReports, domain)
		}
	}

	log.Printf("Starting parallel scan for URL: %s (User ID: %v)", req.URL, userID)

	// Run scans in parallel
	var wg sync.WaitGroup
	var vtResult *services.VTResult
	var urlscanResult *services.URLScanResult
	var mlPrediction *services.MLPrediction
	var domainInfo *services.DomainInfo
	var vtErr, mlErr, domainErr error
	var warnings []ServiceWarning

	// Launch VirusTotal scan
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("VirusTotal: Starting scan...")
		vtResult, vtErr = h.vtService.ScanAndWaitForResult(req.URL, 5)
		if vtErr != nil {
			log.Printf("VirusTotal error: %v", vtErr)
			if serviceErr, ok := vtErr.(*services.ServiceError); ok {
				warnings = append(warnings, ServiceWarning{
					Service:     serviceErr.Service,
					Type:        serviceErr.ErrorType,
					Message:     serviceErr.Message,
					UserMessage: serviceErr.UserMessage,
				})
			}
		} else {
			log.Printf("VirusTotal: Completed - M:%d S:%d H:%d U:%d",
				vtResult.Malicious, vtResult.Suspicious, vtResult.Harmless, vtResult.Undetected)
		}
	}()

	// Launch URLScan.io scan
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("URLScan: Starting scan...")
		scanData, err := h.urlscanService.ScanAndWaitForResult(req.URL, 4)
		if err != nil {
			log.Printf("URLScan error: %v", err)
			if serviceErr, ok := err.(*services.ServiceError); ok {
				warnings = append(warnings, ServiceWarning{
					Service:     serviceErr.Service,
					Type:        serviceErr.ErrorType,
					Message:     serviceErr.Message,
					UserMessage: serviceErr.UserMessage,
				})
			}
		} else {
			urlscanResult = &services.URLScanResult{
				RawData: scanData,
			}
			log.Printf("URLScan: Completed successfully")
		}
	}()

	// Launch ML Model prediction
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("ML Model: Starting prediction...")
		mlPrediction, mlErr = h.mlModelService.PredictURLSafe(req.URL)
		if mlErr != nil {
			log.Printf("ML Model error: %v", mlErr)
			if serviceErr, ok := mlErr.(*services.ServiceError); ok {
				warnings = append(warnings, ServiceWarning{
					Service:     serviceErr.Service,
					Type:        serviceErr.ErrorType,
					Message:     serviceErr.Message,
					UserMessage: serviceErr.UserMessage,
				})
			}
		} else if mlPrediction != nil {
			log.Printf("ML Model: Completed - IsPhishing=%v, Confidence=%.2f%%, SafetyScore=%d/10",
				mlPrediction.IsPhishing, mlPrediction.Confidence*100, mlPrediction.SafetyScore)
		}
	}()

	// Launch Domain Info scan
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Domain Info: Starting analysis...")
		domainInfo, domainErr = h.domainInfoService.GetDomainInfo(req.URL)
		if domainErr != nil {
			log.Printf("Domain Info error: %v", domainErr)
			if serviceErr, ok := domainErr.(*services.ServiceError); ok {
				warnings = append(warnings, ServiceWarning{
					Service:     serviceErr.Service,
					Type:        serviceErr.ErrorType,
					Message:     serviceErr.Message,
					UserMessage: serviceErr.UserMessage,
				})
			}
		} else {
			log.Printf("Domain Info: Completed - Age=%d days, TrustScore=%d/10",
				domainInfo.DomainAge, domainInfo.TrustScore)
		}
	}()

	// Wait for all scans to complete
	wg.Wait()
	log.Printf("All scans completed")

	// Check if we have at least some data
	if vtResult == nil && urlscanResult == nil && mlPrediction == nil && domainInfo == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":    "All security services are currently unavailable. Please try again later.",
			"warnings": warnings,
		})
		return
	}

	// Prepare input for OpenAI analysis
	var combined *services.CombinedAnalysis
	if h.openAIService != nil {
		analysisInput := &services.AnalysisInput{
			URL:              req.URL,
			VirusTotalResult: vtResult,
			CommunityReports: reportStats,
			MLPrediction:     mlPrediction,
			DomainInfo:       domainInfo,
		}

		if urlscanResult != nil {
			analysisInput.URLScanResult = urlscanResult.RawData
		}

		log.Printf("OpenAI: Analyzing combined results...")
		var aiErr error
		combined, aiErr = h.openAIService.AnalyzeCombinedResults(analysisInput)
		if aiErr != nil {
			log.Printf("OpenAI analysis failed: %v", aiErr)
			// Fallback to basic analysis
			combined = h.fallbackAnalysis(vtResult, urlscanResult, mlPrediction, reportStats)
		} else {
			log.Printf("OpenAI: Analysis complete - Verdict=%s SafetyScore=%d/10",
				combined.FinalVerdict, combined.SafetyScore)
		}
	} else {
		log.Printf("OpenAI not configured, using fallback analysis")
		combined = h.fallbackAnalysis(vtResult, urlscanResult, mlPrediction, reportStats)
	}

	// Save to database if user is authenticated
	if userID.(uint) > 0 {
		scanRecord := h.createScanRecord(userID.(uint), req.URL, vtResult, urlscanResult, combined, reportStats, mlPrediction, domainInfo, warnings)
		if err := h.DB.Create(&scanRecord).Error; err != nil {
			log.Printf("Failed to save scan result: %v", err)
		} else {
			log.Printf("Scan result saved to database (ID: %d)", scanRecord.ID)
		}
	}

	// Prepare response
	response := ScanResponse{
		URL:              req.URL,
		IsPhishing:       combined.FinalVerdict != "safe" && combined.FinalVerdict != "low-risk",
		Confidence:       float64(combined.SafetyScore) / 10.0,
		RiskLevel:        h.getRiskLevel(combined.SafetyScore),
		VirusTotalStats:  vtResult,
		URLScanStats:     urlscanResult,
		CombinedAnalysis: combined,
		ReportStats:      reportStats,
		MLPrediction:     mlPrediction,
		DomainInfo:       domainInfo,
		Warnings:         warnings,
		IsCached:         false,
		CacheAge:         "",
	}

	log.Printf("Final verdict: %s (SafetyScore: %d/10, Level: %s)",
		combined.FinalVerdict, combined.SafetyScore, response.RiskLevel)

	c.JSON(http.StatusOK, response)
}

// buildResponseFromResult reconstructs a full response from a database Result record
func (h *ScanHandler) buildResponseFromResult(result *models.Result, isCached bool, cacheAge time.Duration) ScanResponse {
	// Reconstruct VTResult
	var vtResult *services.VTResult
	if result.VTTotalScans > 0 {
		vtResult = &services.VTResult{
			Malicious:  result.VTMalicious,
			Suspicious: result.VTSuspicious,
			Harmless:   result.VTHarmless,
			Undetected: result.VTUndetected,
			TotalScans: result.VTTotalScans,
			IsPhishing: result.VTMalicious > 0 || result.VTSuspicious > 2,
			Confidence: float64(result.VTMalicious+result.VTSuspicious) / float64(result.VTTotalScans),
		}
	}

	// Reconstruct URLScanResult
	var urlscanResult *services.URLScanResult
	if result.URLScanDomain != "" {
		urlscanResult = &services.URLScanResult{
			RawData: &services.URLScanResultCondensed{
				URL:     result.URL,
				Domain:  result.URLScanDomain,
				IP:      result.URLScanIP,
				Country: result.URLScanCountry,
				Server:  result.URLScanServer,
				Verdicts: services.URLScanVerdicts{
					Overall: services.URLScanVerdict{
						Score:     result.URLScanScore,
						Malicious: result.URLScanMalicious,
					},
				},
				Stats: services.URLScanStats{
					MaliciousRequests: result.URLScanMaliciousReq,
					TotalRequests:     result.URLScanTotalReq,
				},
				Page: services.URLScanPageInfo{
					Domain: result.URLScanDomain,
					Title:  result.URLScanPageTitle,
					Server: result.URLScanServer,
				},
			},
		}
	}

	// Reconstruct MLPrediction
	var mlPrediction *services.MLPrediction
	if result.MLConfidence > 0 {
		// Calculate probabilities based on the stored data
		phishingProb := 0.0
		legitimateProb := 0.0
		
		if result.MLIsPhishing {
			// If it's phishing, the confidence represents phishing probability
			phishingProb = result.MLConfidence
			legitimateProb = 1.0 - result.MLConfidence
		} else {
			// If it's legitimate, the confidence represents legitimate probability
			legitimateProb = result.MLConfidence
			phishingProb = 1.0 - result.MLConfidence
		}
		
		mlPrediction = &services.MLPrediction{
			URL:                   result.URL,
			IsPhishing:            result.MLIsPhishing,
			IsLegitimate:          !result.MLIsPhishing,
			Confidence:            result.MLConfidence,
			PhishingProbability:   phishingProb,
			LegitimateProbability: legitimateProb,
			SafetyScore:             result.MLSafetyScore,
		}
	}

	// Reconstruct DomainInfo
	var domainInfo *services.DomainInfo
	if result.DomainAge > 0 || result.DomainTrustScore > 0 {
		domainInfo = &services.DomainInfo{
			Domain:     extractDomain(result.URL),
			DomainAge:  result.DomainAge,
			TrustScore: result.DomainTrustScore,
		}

		if result.DomainRegistrar != "" {
			domainInfo.WhoisData = &services.WhoisData{
				DomainName:        extractDomain(result.URL),
				Registrar:         result.DomainRegistrar,
				CreatedDate:       result.DomainCreatedDate,
				ExpiresDate:       result.DomainExpiresDate,
				DomainAge:         result.DomainAge,
				Registrant:        result.DomainRegistrant,
				RegistrantCountry: result.DomainCountry,
			}
		}

		if result.SSLIssuer != "" {
			domainInfo.SSLCertificate = &services.SSLCertificate{
				Valid:           result.SSLValid,
				ValidFrom:       result.SSLValidFrom,
				ValidTo:         result.SSLValidTo,
				Issuer:          result.SSLIssuer,
				CommonName:      result.SSLCommonName,
				DaysUntilExpiry: result.SSLExpiryDays,
				IsExpired:       result.SSLIsExpired,
				IsSelfSigned:    result.SSLIsSelfSigned,
				IsWildcard:      result.SSLIsWildcard,
			}
		}

		if result.DomainRiskIndicators != "" {
			var riskIndicators []string
			json.Unmarshal([]byte(result.DomainRiskIndicators), &riskIndicators)
			domainInfo.RiskIndicators = riskIndicators
		}
	}

	// Reconstruct ReportStats
	var reportStats *models.ReportStatistics
	if result.ReportTotalReports > 0 {
		reportStats = &models.ReportStatistics{
			Domain:        result.ReportDomain,
			TotalReports:  result.ReportTotalReports,
			RecentReports: result.ReportRecentReports,
			Categories:    make(map[string]int),
		}
	}

	// Reconstruct CombinedAnalysis
	combined := &services.CombinedAnalysis{
		FinalVerdict:   result.FinalVerdict,
		SafetyScore:    result.SafetyScore,
		Recommendation: result.Recommendation,
		KeyFindings:    result.KeyFindings,
	}

	// Parse warnings
	var warnings []ServiceWarning
	if result.ServiceWarnings != "" && result.ServiceWarnings != "null" && result.ServiceWarnings != "[]" {
		json.Unmarshal([]byte(result.ServiceWarnings), &warnings)
	}

	// Format cache age
	cacheAgeStr := ""
	if isCached {
		cacheAgeStr = h.cacheService.FormatCacheAge(cacheAge)
	}

	return ScanResponse{
		URL:              result.URL,
		IsPhishing:       result.IsPhishing,
		Confidence:       result.Confidence,
		RiskLevel:        result.RiskLevel,
		VirusTotalStats:  vtResult,
		URLScanStats:     urlscanResult,
		CombinedAnalysis: combined,
		ReportStats:      reportStats,
		MLPrediction:     mlPrediction,
		DomainInfo:       domainInfo,
		Warnings:         warnings,
		IsCached:         isCached,
		CacheAge:         cacheAgeStr,
	}
}

// fallbackAnalysis - Basic analysis if OpenAI fails
func (h *ScanHandler) fallbackAnalysis(
	vt *services.VTResult,
	urlscan *services.URLScanResult,
	mlPrediction *services.MLPrediction,
	reportStats *models.ReportStatistics,
) *services.CombinedAnalysis {
	verdict := "safe"
	safetyScore := 10 // Start with maximum safety (10 = safest)
	recommendation := "This URL appears to be safe based on available data."
	keyFindings := "Analysis completed with multiple threat intelligence sources."

	sourcesChecked := 0
	safetyScores := []int{}
	hasNonMLEvidence := false

	// Track if we have strong technical evidence
	vtEvidence := false
	urlscanEvidence := false
	communityEvidence := false

	// Analyze VirusTotal (STRONG EVIDENCE - Check first)
	if vt != nil && vt.TotalScans > 0 {
		sourcesChecked++

		if vt.Malicious > 0 {
			vtEvidence = true
			hasNonMLEvidence = true
			maliciousPercent := float64(vt.Malicious) / float64(vt.TotalScans)
			var vtSafety int

			if maliciousPercent > 0.1 || vt.Malicious >= 3 {
				// Multiple vendors detected threat - very dangerous
				vtSafety = 1
			} else if vt.Malicious >= 1 {
				// At least one vendor detected threat - suspicious
				vtSafety = 3
			} else if vt.Suspicious > 2 {
				// Multiple suspicious flags - low risk
				vtSafety = 6
			} else {
				// Clean scan
				vtSafety = 10
			}

			safetyScores = append(safetyScores, vtSafety)

			if vtSafety <= 3 {
				if safetyScore > vtSafety {
					safetyScore = vtSafety
					verdict = "dangerous"
					recommendation = "⚠️ HIGH RISK: Multiple security vendors flagged this URL as malicious."
					keyFindings = fmt.Sprintf("%d out of %d security vendors detected malicious activity.", vt.Malicious, vt.TotalScans)
				}
			} else if vtSafety <= 6 {
				if safetyScore > vtSafety {
					safetyScore = vtSafety
					verdict = "suspicious"
					recommendation = "⚠️ CAUTION: Security vendors detected concerning activity."
					keyFindings = fmt.Sprintf("%d vendors flagged suspicious indicators.", vt.Malicious+vt.Suspicious)
				}
			}
		} else {
			// VirusTotal clean - add high safety score
			safetyScores = append(safetyScores, 10)
		}
	}

	// Analyze URLScan (STRONG EVIDENCE)
	if urlscan != nil && urlscan.RawData != nil {
		sourcesChecked++

		if urlscan.RawData.Verdicts.Overall.Malicious {
			urlscanEvidence = true
			hasNonMLEvidence = true
			urlscanSafety := 2
			safetyScores = append(safetyScores, urlscanSafety)

			if safetyScore > urlscanSafety {
				safetyScore = urlscanSafety
				verdict = "dangerous"
				recommendation = "⚠️ HIGH RISK: URLScan.io detected malicious activity on this page."
				keyFindings = "Live page scan revealed malicious behavior including suspicious requests or scripts."
			}
		} else if urlscan.RawData.Stats.MaliciousRequests > 0 {
			urlscanEvidence = true
			hasNonMLEvidence = true
			urlscanSafety := 5
			safetyScores = append(safetyScores, urlscanSafety)

			if safetyScore > urlscanSafety {
				safetyScore = urlscanSafety
				verdict = "suspicious"
			}
		} else {
			// URLScan clean
			safetyScores = append(safetyScores, 10)
		}
	}

	// Analyze Community Reports (MEDIUM EVIDENCE)
	if reportStats != nil && reportStats.TotalReports > 0 {
		sourcesChecked++
		communityEvidence = true
		hasNonMLEvidence = true

		var reportSafety int

		if reportStats.TotalReports >= 5 {
			reportSafety = 2 // Multiple reports - very dangerous
		} else if reportStats.TotalReports >= 2 {
			reportSafety = 4 // Several reports - suspicious
		} else {
			reportSafety = 6 // One report - low risk
		}

		safetyScores = append(safetyScores, reportSafety)

		if safetyScore > reportSafety {
			safetyScore = reportSafety
			if reportStats.TotalReports >= 5 {
				verdict = "dangerous"
				recommendation = fmt.Sprintf("⚠️ HIGH RISK: %d community reports flagged this domain as malicious.", reportStats.TotalReports)
			} else if reportStats.TotalReports >= 2 {
				verdict = "suspicious"
				recommendation = fmt.Sprintf("⚠️ CAUTION: %d users reported this domain for suspicious activity.", reportStats.TotalReports)
			} else {
				verdict = "low-risk"
				recommendation = "ℹ️ LOW RISK: One community report exists for this domain. Proceed with caution."
			}
			keyFindings = fmt.Sprintf("Community intelligence: %d report(s) submitted for suspicious activity.", reportStats.TotalReports)
		}
	}

	// Analyze ML Model prediction (WEAK EVIDENCE - Must have other evidence)
	if mlPrediction != nil {
		sourcesChecked++

		if mlPrediction.IsPhishing {
			// ML SafetyScore now follows the same scale: 10=safest, 0=most dangerous
			mlSafetyScore := mlPrediction.SafetyScore

			// CRITICAL: ML prediction alone cannot change verdict
			// Only use ML if we have OTHER evidence
			if hasNonMLEvidence {
				safetyScores = append(safetyScores, mlSafetyScore)

				// ML can only reinforce existing findings, not create new ones
				if mlPrediction.SafetyScore <= 3 && safetyScore <= 5 {
					// ML agrees with other evidence (low safety = phishing)
					keyFindings += fmt.Sprintf(" ML model confirmed phishing patterns (%.0f%% confidence).", mlPrediction.Confidence*100)
				} else if mlPrediction.SafetyScore <= 6 && safetyScore <= 7 {
					keyFindings += fmt.Sprintf(" ML detected suspicious URL patterns (%.0f%% confidence).", mlPrediction.Confidence*100)
				}
			} else {
				// ML is the ONLY evidence - IGNORE IT
				log.Printf("ML Model detected phishing (%.0f%% confidence) but NO other evidence found - IGNORING ML prediction", mlPrediction.Confidence*100)
				safetyScore = 9 // Must be safe if only ML detected it
				verdict = "safe"
				recommendation = "✅ This URL appears to be safe. No credible threats detected across security sources."
				keyFindings = "All technical security checks passed. ML prediction ignored due to lack of supporting evidence."
			}
		} else {
			// ML says it's legitimate - use its safety score
			safetyScores = append(safetyScores, mlPrediction.SafetyScore)
		}
	}

	// Calculate final safety score using conservative approach
	if len(safetyScores) > 1 {
		// Take the MINIMUM safety score (most conservative approach)
		minSafety := 10
		for _, safety := range safetyScores {
			if safety < minSafety {
				minSafety = safety
			}
		}

		// Only update if we have non-ML evidence or ML agrees with other sources
		if hasNonMLEvidence || minSafety >= 9 {
			safetyScore = minSafety
		}
	} else if len(safetyScores) == 1 {
		// Only one source
		if hasNonMLEvidence {
			safetyScore = safetyScores[0]
		}
		// If only ML, keep safetyScore at 10 (default safe)
	}

	// Determine final verdict based on safety score
	if safetyScore <= 2 {
		verdict = "dangerous"
		if recommendation == "This URL appears to be safe based on available data." {
			recommendation = "⚠️ HIGH RISK: Strong evidence indicates this URL is malicious. Do not visit or interact with this site."
		}
	} else if safetyScore <= 5 {
		verdict = "suspicious"
		if recommendation == "This URL appears to be safe based on available data." {
			recommendation = "⚠️ CAUTION: Multiple indicators suggest this URL may be malicious. Exercise extreme caution."
		}
	} else if safetyScore <= 8 {
		verdict = "low-risk"
		if recommendation == "This URL appears to be safe based on available data." {
			recommendation = "ℹ️ LOW RISK: Minor concerns detected, but the site appears mostly safe. Stay vigilant."
		}
	} else {
		// 9-10 = safe
		verdict = "safe"
		recommendation = "✅ This URL appears to be safe. No significant threats detected across all security sources."
		keyFindings = "Comprehensive analysis found no credible security threats."
	}

	log.Printf("Fallback Analysis Complete: Verdict=%s, SafetyScore=%d/10, Sources=%d (VT:%v, URLScan:%v, Community:%v, ML:%v)",
		verdict, safetyScore, sourcesChecked, vtEvidence, urlscanEvidence, communityEvidence, mlPrediction != nil)

	return &services.CombinedAnalysis{
		FinalVerdict:   verdict,
		SafetyScore:    safetyScore, // Changed from OverallRisk
		Recommendation: recommendation,
		KeyFindings:    keyFindings,
	}
}

func (h *ScanHandler) getRiskLevel(safetyScore int) string {
	if safetyScore <= 2 {
		return "High"
	} else if safetyScore <= 5 {
		return "Medium"
	} else if safetyScore <= 8 {
		return "Low"
	}
	return "Safe"
}

// createScanRecord - Convert scan results to database model
func (h *ScanHandler) createScanRecord(
	userID uint,
	url string,
	vt *services.VTResult,
	urlscan *services.URLScanResult,
	combined *services.CombinedAnalysis,
	reportStats *models.ReportStatistics,
	mlPrediction *services.MLPrediction,
	domainInfo *services.DomainInfo,
	warnings []ServiceWarning,
) models.Result {
	record := models.Result{
		UserID:         userID,
		URL:            url,
		IsPhishing:     combined.FinalVerdict != "safe" && combined.FinalVerdict != "low-risk",
		Confidence:     float64(combined.SafetyScore) / 10.0,
		RiskLevel:      h.getRiskLevel(combined.SafetyScore),
		FinalVerdict:   combined.FinalVerdict,
		SafetyScore:    combined.SafetyScore,
		Recommendation: combined.Recommendation,
		KeyFindings:    combined.KeyFindings,
		ScanDate:       time.Now(),
	}

	// Add VirusTotal data if available
	if vt != nil {
		record.VTMalicious = vt.Malicious
		record.VTSuspicious = vt.Suspicious
		record.VTHarmless = vt.Harmless
		record.VTUndetected = vt.Undetected
		record.VTTotalScans = vt.TotalScans
	}

	// Add URLScan data if available
	if urlscan != nil && urlscan.RawData != nil {
		record.URLScanDomain = urlscan.RawData.Domain
		record.URLScanIP = urlscan.RawData.IP
		record.URLScanCountry = urlscan.RawData.Country
		record.URLScanServer = urlscan.RawData.Server
		record.URLScanPageTitle = urlscan.RawData.Page.Title
		record.URLScanMalicious = urlscan.RawData.Verdicts.Overall.Malicious
		record.URLScanMaliciousReq = urlscan.RawData.Stats.MaliciousRequests
		record.URLScanTotalReq = urlscan.RawData.Stats.TotalRequests
		record.URLScanScore = urlscan.RawData.Verdicts.Overall.Score
	}

	// Add Community Reports
	if reportStats != nil {
		record.ReportDomain = reportStats.Domain
		record.ReportTotalReports = reportStats.TotalReports
		record.ReportRecentReports = reportStats.RecentReports
	}

	// Add ML Prediction data
	if mlPrediction != nil {
		record.MLIsPhishing = mlPrediction.IsPhishing
		record.MLConfidence = mlPrediction.Confidence
		record.MLSafetyScore = mlPrediction.SafetyScore
	}

	// Add Domain Info data
	if domainInfo != nil {
		record.DomainAge = domainInfo.DomainAge
		record.DomainTrustScore = domainInfo.TrustScore

		// Save WHOIS data
		if domainInfo.WhoisData != nil {
			record.DomainRegistrar = domainInfo.WhoisData.Registrar
			record.DomainCreatedDate = domainInfo.WhoisData.CreatedDate
			record.DomainExpiresDate = domainInfo.WhoisData.ExpiresDate
			record.DomainRegistrant = domainInfo.WhoisData.Registrant
			record.DomainCountry = domainInfo.WhoisData.RegistrantCountry
		}

		// Save SSL Certificate data
		if domainInfo.SSLCertificate != nil {
			record.SSLValid = domainInfo.SSLCertificate.Valid
			record.SSLIssuer = domainInfo.SSLCertificate.Issuer
			record.SSLCommonName = domainInfo.SSLCertificate.CommonName
			record.SSLValidFrom = domainInfo.SSLCertificate.ValidFrom
			record.SSLValidTo = domainInfo.SSLCertificate.ValidTo
			record.SSLExpiryDays = domainInfo.SSLCertificate.DaysUntilExpiry
			record.SSLIsExpired = domainInfo.SSLCertificate.IsExpired
			record.SSLIsSelfSigned = domainInfo.SSLCertificate.IsSelfSigned
			record.SSLIsWildcard = domainInfo.SSLCertificate.IsWildcard
		}

		// Save Risk Indicators as JSON string
		if len(domainInfo.RiskIndicators) > 0 {
			riskJSON, err := json.Marshal(domainInfo.RiskIndicators)
			if err == nil {
				record.DomainRiskIndicators = string(riskJSON)
			}
		}
	}

	// Save Service Warnings as JSON string
	if len(warnings) > 0 {
		warningsJSON, err := json.Marshal(warnings)
		if err == nil {
			record.ServiceWarnings = string(warningsJSON)
			log.Printf("Saving %d warnings to database", len(warnings))
		} else {
			log.Printf("Failed to marshal warnings: %v", err)
		}
	}

	return record
}