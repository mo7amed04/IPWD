package handlers

import (
	"log"
	"net/http"
	"sync"
	"time"

	"os"

	"github.com/gin-gonic/gin"
	"github.com/mo7amed04/ipwd-platform/backend/models"
	"github.com/mo7amed04/ipwd-platform/backend/services"
	"gorm.io/gorm"
)

type PublicAPIHandler struct {
	db                *gorm.DB
	virusTotalService *services.VirusTotalService
	urlScanService    *services.URLScanService
	domainInfoService *services.DomainInfoService
	mlModelService    *services.MLModelService
	openAIService     *services.OpenAIService
	localScanService  *services.LocalScannerService
}

func NewPublicAPIHandler(db *gorm.DB) *PublicAPIHandler {
	return &PublicAPIHandler{
		db:                db,
		virusTotalService: services.NewVirusTotalService(os.Getenv("VIRUSTOTAL_API_KEY")),
		urlScanService:    services.NewURLScanService(os.Getenv("URLSCAN_API_KEY")),
		domainInfoService: services.NewDomainInfoService(os.Getenv("WHOIS_API_KEY")),
		mlModelService:    services.NewMLModelService(os.Getenv("ML_SERVICE_URL")),
		openAIService:     services.NewOpenAIService(os.Getenv("OPENAI_API_KEY")),
		localScanService:  services.NewLocalScannerService(),
	}
}

// PublicCheckRequest - Request structure for public API
type PublicCheckRequest struct {
	URL string `json:"url" binding:"required"`
}

// PublicCheckResponse - Simple response for public API
type PublicCheckResponse struct {
	URL        string `json:"url"`
	IsPhishing bool   `json:"is_phishing"`
}

// CheckURL - Simple public endpoint that returns only is_phishing boolean
func (h *PublicAPIHandler) CheckURL(c *gin.Context) {
	var req PublicCheckRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request. Please provide a valid URL in JSON format: {\"url\": \"https://example.com\"}",
		})
		return
	}

	// validate URL format
	if err := services.ValidateURL(req.URL); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Message})
		return
	}

	log.Printf("Public API: Starting parallel analysis for %s", req.URL)

	// Run the complete scan using all services in parallel
	isPhishing, err := h.performParallelScan(req.URL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Analysis failed. Please try again later.",
		})
		return
	}

	// Return simple response
	response := PublicCheckResponse{
		URL:        req.URL,
		IsPhishing: isPhishing,
	}

	c.JSON(http.StatusOK, response)
}

// performParallelScan - Runs all scanning services in parallel and returns is_phishing boolean
func (h *PublicAPIHandler) performParallelScan(url string) (bool, error) {
	log.Printf("Public API: Running parallel comprehensive scan for %s", url)

	// Variables to hold results from each service
	var wg sync.WaitGroup
	var localResult *services.LocalScanResult
	var vtResult *services.VTResult
	var urlscanResult *services.URLScanResultCondensed
	var domainInfo *services.DomainInfo
	var mlResult *services.MLPrediction
	var reportStats *models.ReportStatistics

	// Launch Local Scan
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Public API - LocalScanner: Starting...")
		result, err := h.localScanService.ScanURL(url)
		if err != nil {
			log.Printf("Public API - LocalScanner error: %v (continuing)", err)
		} else {
			localResult = result
			log.Printf("Public API - LocalScanner: Completed - Score=%d/10", result.Heuristics.OverallScore)
		}
	}()

	// Launch VirusTotal Scan
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Public API - VirusTotal: Starting...")
		result, err := h.virusTotalService.ScanAndWaitForResult(url, 5)
		if err != nil {
			log.Printf("Public API - VirusTotal error: %v (continuing)", err)
		} else {
			vtResult = result
			log.Printf("Public API - VirusTotal: Completed - M:%d S:%d H:%d U:%d",
				result.Malicious, result.Suspicious, result.Harmless, result.Undetected)
		}
	}()

	// Launch URLScan.io
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Public API - URLScan: Starting...")
		result, err := h.urlScanService.ScanAndWaitForResult(url, 3)
		if err != nil {
			log.Printf("Public API - URLScan error: %v (continuing)", err)
		} else {
			urlscanResult = result
			log.Printf("Public API - URLScan: Completed successfully")
		}
	}()

	// Launch Domain Info
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Public API - Domain Info: Starting...")
		result, err := h.domainInfoService.GetDomainInfo(url)
		if err != nil {
			log.Printf("Public API - Domain Info error: %v (continuing)", err)
		} else {
			domainInfo = result
			log.Printf("Public API - Domain Info: Completed - Age=%d days, TrustScore=%d/10",
				result.DomainAge, result.TrustScore)
		}
	}()

	// Launch ML Prediction
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Public API - ML Model: Starting...")
		result, err := h.mlModelService.PredictURLSafe(url)
		if err != nil {
			log.Printf("Public API - ML Model error: %v (continuing)", err)
		} else {
			mlResult = result
			log.Printf("Public API - ML Model: Completed - IsPhishing=%v, Confidence=%.2f%%, SafetyScore=%d/10",
				result.IsPhishing, result.Confidence*100, result.SafetyScore)
		}
	}()

	// Launch Community Reports Check
	wg.Add(1)
	go func() {
		defer wg.Done()
		log.Printf("Public API - Community Reports: Checking...")

		// Calculate 30 days ago timestamp
		thirtyDaysAgo := time.Now().AddDate(0, 0, -30)

		var stats struct {
			TotalReports  int `json:"total_reports"`
			RecentReports int `json:"recent_reports"`
		}

		h.db.Raw(`
			SELECT 
				COUNT(*) as total_reports,
				COUNT(CASE WHEN created_at >= ? THEN 1 END) as recent_reports
			FROM reports
			WHERE url = ?
		`, thirtyDaysAgo, url).Scan(&stats)

		reportStats = &models.ReportStatistics{
			TotalReports:  stats.TotalReports,
			RecentReports: stats.RecentReports,
		}

		if reportStats.TotalReports > 0 {
			log.Printf("Public API - Community Reports: Found %d reports (%d recent)",
				reportStats.TotalReports, reportStats.RecentReports)
		} else {
			log.Printf("Public API - Community Reports: No reports found")
		}
	}()

	// Wait for all scans to complete
	wg.Wait()
	log.Printf("Public API: All parallel scans completed")

	// Check if we have at least some data
	if vtResult == nil && urlscanResult == nil && mlResult == nil && domainInfo == nil && localResult == nil {
		log.Printf("Public API: All services failed")
		return false, nil // Return safe by default if all services fail
	}

	// Analyze with OpenAI if available
	if h.openAIService != nil {
		analysisInput := &services.AnalysisInput{
			URL:              url,
			VirusTotalResult: vtResult,
			URLScanResult:    urlscanResult,
			LocalScanResult:  localResult,
			CommunityReports: reportStats,
			MLPrediction:     mlResult,
			DomainInfo:       domainInfo,
		}

		log.Printf("Public API - OpenAI: Analyzing combined results...")
		aiAnalysis, err := h.openAIService.AnalyzeCombinedResults(analysisInput)
		if err != nil {
			log.Printf("Public API - OpenAI analysis error: %v (using fallback)", err)
			// Fallback logic
			return h.fallbackDecision(localResult, vtResult, mlResult, domainInfo, reportStats), nil
		}

		// Return true if dangerous or suspicious
		isPhishing := aiAnalysis.FinalVerdict == "dangerous" || aiAnalysis.FinalVerdict == "suspicious"

		log.Printf("Public API: Analysis complete - IsPhishing=%v, Verdict=%s, SafetyScore=%d/10",
			isPhishing, aiAnalysis.FinalVerdict, aiAnalysis.SafetyScore)

		return isPhishing, nil
	}

	// No OpenAI available, use fallback
	log.Printf("Public API: OpenAI not configured, using fallback analysis")
	return h.fallbackDecision(localResult, vtResult, mlResult, domainInfo, reportStats), nil
}

// fallbackDecision - Simple fallback logic if OpenAI is unavailable
func (h *PublicAPIHandler) fallbackDecision(
	localResult *services.LocalScanResult,
	vtResult *services.VTResult,
	mlResult *services.MLPrediction,
	domainInfo *services.DomainInfo,
	reportStats *models.ReportStatistics,
) bool {
	log.Printf("Public API: Running fallback decision logic")

	// Check VirusTotal - most reliable (STRONG EVIDENCE)
	if vtResult != nil {
		if vtResult.Malicious > 0 {
			log.Printf("Public API Fallback: VirusTotal detected %d malicious vendors - PHISHING", vtResult.Malicious)
			return true
		}
		if vtResult.Suspicious > 2 {
			log.Printf("Public API Fallback: VirusTotal detected %d suspicious vendors - PHISHING", vtResult.Suspicious)
			return true
		}
	}

	// Check local scan heuristics
	if localResult != nil && localResult.Heuristics.OverallScore > 6 {
		log.Printf("Public API Fallback: Local scan heuristic score %d/10 - PHISHING", localResult.Heuristics.OverallScore)
		return true
	}

	// Check community reports (MEDIUM EVIDENCE)
	if reportStats != nil && reportStats.TotalReports >= 2 {
		log.Printf("Public API Fallback: %d community reports found - PHISHING", reportStats.TotalReports)
		return true
	}

	// Check domain age - very new domains are suspicious
	if domainInfo != nil {
		if domainInfo.DomainAge < 7 {
			log.Printf("Public API Fallback: Domain age %d days (<7) - PHISHING", domainInfo.DomainAge)
			return true
		}
		if domainInfo.TrustScore < 4 {
			log.Printf("Public API Fallback: Domain trust score %d/10 (<4) - PHISHING", domainInfo.TrustScore)
			return true
		}
		// Check SSL issues
		if domainInfo.SSLCertificate != nil {
			if domainInfo.SSLCertificate.IsExpired {
				log.Printf("Public API Fallback: SSL certificate expired - PHISHING")
				return true
			}
			if domainInfo.SSLCertificate.IsSelfSigned {
				log.Printf("Public API Fallback: Self-signed SSL certificate - PHISHING")
				return true
			}
		}
	}

	// ML prediction is WEAK evidence - only use if we have NO other evidence
	hasOtherEvidence := (vtResult != nil && vtResult.TotalScans > 0) ||
		(localResult != nil) ||
		(reportStats != nil && reportStats.TotalReports > 0) ||
		(domainInfo != nil)

	if !hasOtherEvidence && mlResult != nil && mlResult.IsPhishing {
		// ML is the ONLY evidence - IGNORE IT
		log.Printf("Public API Fallback: ML predicted phishing but NO other evidence - IGNORING ML, verdict: SAFE")
		return false
	}

	// If we have other evidence and ML agrees, consider it
	if hasOtherEvidence && mlResult != nil && mlResult.IsPhishing && mlResult.SafetyScore <= 5 {
		log.Printf("Public API Fallback: ML supports other evidence (SafetyScore=%d/10) - PHISHING", mlResult.SafetyScore)
		return true
	}

	// Default to safe
	log.Printf("Public API Fallback: No strong indicators found - SAFE")
	return false
}
