package services

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type VirusTotalService struct {
	apiKey     string
	httpClient *http.Client
}

func NewVirusTotalService(apiKey string) *VirusTotalService {
	return &VirusTotalService{
		apiKey: apiKey,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// VTScanResponse - Response structure from POST /urls endpoint
type VTScanResponse struct {
	Data struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"data"`
}

// VTAnalysisResponse - Response structure from GET /analyses/{id} and GET /urls/{id}
type VTAnalysisResponse struct {
	Data struct {
		Attributes struct {
			Status string `json:"status"`

			// Stats from /analyses/:id endpoint
			Stats struct {
				Harmless   int `json:"harmless"`
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Undetected int `json:"undetected"`
			} `json:"stats"`

			// LastAnalysisStats from /urls/{id} endpoint
			LastAnalysisStats struct {
				Harmless   int `json:"harmless"`
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Undetected int `json:"undetected"`
			} `json:"last_analysis_stats"`
		} `json:"attributes"`
	} `json:"data"`
}

// VTResult - Processed result structure for frontend
type VTResult struct {
	Malicious  int     `json:"malicious"`
	Suspicious int     `json:"suspicious"`
	Harmless   int     `json:"harmless"`
	Undetected int     `json:"undetected"`
	TotalScans int     `json:"total_scans"`
	IsPhishing bool    `json:"is_phishing"`
	Confidence float64 `json:"confidence"`
}

// extractStats - Helper function to extract stats from either endpoint response
func extractStats(attrs *struct {
	Status            string `json:"status"`
	Stats             struct {
		Harmless   int `json:"harmless"`
		Malicious  int `json:"malicious"`
		Suspicious int `json:"suspicious"`
		Undetected int `json:"undetected"`
	} `json:"stats"`
	LastAnalysisStats struct {
		Harmless   int `json:"harmless"`
		Malicious  int `json:"malicious"`
		Suspicious int `json:"suspicious"`
		Undetected int `json:"undetected"`
	} `json:"last_analysis_stats"`
}) (int, int, int, int) {
	// If Stats has data → this is from /analyses/:id endpoint
	if attrs.Stats.Harmless != 0 ||
		attrs.Stats.Malicious != 0 ||
		attrs.Stats.Suspicious != 0 ||
		attrs.Stats.Undetected != 0 {
		return attrs.Stats.Malicious,
			attrs.Stats.Suspicious,
			attrs.Stats.Harmless,
			attrs.Stats.Undetected
	}

	// Otherwise use last_analysis_stats from /urls/:id endpoint
	return attrs.LastAnalysisStats.Malicious,
		attrs.LastAnalysisStats.Suspicious,
		attrs.LastAnalysisStats.Harmless,
		attrs.LastAnalysisStats.Undetected
}

// ScanURL - Submit URL to VirusTotal for scanning
func (vt *VirusTotalService) ScanURL(urlToScan string) (string, error) {
	if vt.apiKey == "" {
		return "", errors.New("VirusTotal API key not configured")
	}

	apiURL := "https://www.virustotal.com/api/v3/urls"

	data := url.Values{}
	data.Set("url", urlToScan)

	req, err := http.NewRequest("POST", apiURL, strings.NewReader(data.Encode()))
	if err != nil {
		return "", err
	}

	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", vt.apiKey)
	req.Header.Add("content-type", "application/x-www-form-urlencoded")

	res, err := vt.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(res.Body)

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("VirusTotal API error (status %d): %s", res.StatusCode, string(body))
	}

	var scan VTScanResponse
	if err := json.Unmarshal(body, &scan); err != nil {
		return "", err
	}

	log.Printf("VirusTotal: URL submitted successfully (Analysis ID: %s)", scan.Data.ID)
	return scan.Data.ID, nil
}

// GetURLReport - Get analysis report by analysis ID
func (vt *VirusTotalService) GetURLReport(analysisID string) (*VTResult, error) {
	if vt.apiKey == "" {
		return nil, errors.New("VirusTotal API key not configured")
	}

	apiURL := fmt.Sprintf("https://www.virustotal.com/api/v3/analyses/%s", analysisID)

	req, _ := http.NewRequest("GET", apiURL, nil)
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", vt.apiKey)

	res, err := vt.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(res.Body)

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VirusTotal API error (status %d): %s", res.StatusCode, string(body))
	}

	var r VTAnalysisResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}

	status := r.Data.Attributes.Status
	log.Printf("VirusTotal: Analysis status - %s", status)

	if status != "completed" {
		return nil, errors.New("analysis not completed yet")
	}

	malicious, suspicious, harmless, undetected := extractStats(&r.Data.Attributes)
	total := malicious + suspicious + harmless + undetected

	confidence := 0.0
	if total > 0 {
		confidence = float64(malicious+suspicious) / float64(total)
	}

	log.Printf("VirusTotal: Results - M:%d S:%d H:%d U:%d Total:%d", 
		malicious, suspicious, harmless, undetected, total)

	return &VTResult{
		Malicious:  malicious,
		Suspicious: suspicious,
		Harmless:   harmless,
		Undetected: undetected,
		TotalScans: total,
		IsPhishing: malicious > 0 || suspicious > 2,
		Confidence: confidence,
	}, nil
}

// GetURLReportByURL - Get report using URL directly (checks cached results)
func (vt *VirusTotalService) GetURLReportByURL(urlToCheck string) (*VTResult, error) {
	if vt.apiKey == "" {
		return nil, errors.New("VirusTotal API key not configured")
	}

	// Encode URL in base64 without padding
	encoded := base64.RawURLEncoding.EncodeToString([]byte(urlToCheck))
	apiURL := fmt.Sprintf("https://www.virustotal.com/api/v3/urls/%s", encoded)

	req, _ := http.NewRequest("GET", apiURL, nil)
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", vt.apiKey)

	res, err := vt.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(res.Body)

	if res.StatusCode == http.StatusNotFound {
		return nil, errors.New("URL not found in VirusTotal database")
	}

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VirusTotal API error (status %d): %s", res.StatusCode, string(body))
	}

	var r VTAnalysisResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}

	malicious, suspicious, harmless, undetected := extractStats(&r.Data.Attributes)
	total := malicious + suspicious + harmless + undetected

	confidence := 0.0
	if total > 0 {
		confidence = float64(malicious+suspicious) / float64(total)
	}

	log.Printf("VirusTotal: Cached results found - M:%d S:%d H:%d U:%d Total:%d", 
		malicious, suspicious, harmless, undetected, total)

	return &VTResult{
		Malicious:  malicious,
		Suspicious: suspicious,
		Harmless:   harmless,
		Undetected: undetected,
		TotalScans: total,
		IsPhishing: malicious > 0 || suspicious > 2,
		Confidence: confidence,
	}, nil
}

// ScanAndWaitForResult - Scan URL and retry until results are ready
func (vt *VirusTotalService) ScanAndWaitForResult(urlToScan string, maxRetries int) (*VTResult, error) {
	if vt.apiKey == "" {
		return nil, NewInvalidKeyError("VirusTotal")
	}

	log.Printf("VirusTotal: Checking URL - %s", urlToScan)

	// First, try to get existing cached report
	existing, err := vt.GetURLReportByURL(urlToScan)
	if err == nil {
		log.Printf("VirusTotal: Found cached report!")
		return existing, nil
	}

	log.Printf("VirusTotal: No cached report, submitting for new scan...")

	// Submit URL for scanning
	analysisID, err := vt.ScanURL(urlToScan)
	if err != nil {
		// Check for specific error types
		if strings.Contains(err.Error(), "status 429") {
			return nil, NewRateLimitError("VirusTotal")
		} else if strings.Contains(err.Error(), "status 401") || strings.Contains(err.Error(), "status 403") {
			return nil, NewInvalidKeyError("VirusTotal")
		} else if strings.Contains(err.Error(), "timeout") {
			return nil, NewTimeoutError("VirusTotal")
		}
		return nil, NewUnavailableError("VirusTotal")
	}

	log.Printf("VirusTotal: Waiting for analysis to complete (max %d retries)...", maxRetries)

	// Retry with exponential backoff until ready
	delay := 3 * time.Second
	for i := 0; i < maxRetries; i++ {
		log.Printf("VirusTotal: Retry %d/%d (waiting %v)...", i+1, maxRetries, delay)
		time.Sleep(delay)

		result, err := vt.GetURLReport(analysisID)
		if err != nil {
			if strings.Contains(err.Error(), "not completed yet") {
				// Analysis still in progress, increase delay
				delay = time.Duration(float64(delay) * 1.5)
				if delay > 15*time.Second {
					delay = 15 * time.Second
				}
				continue
			}
			if strings.Contains(err.Error(), "status 429") {
				return nil, NewRateLimitError("VirusTotal")
			}
			return nil, fmt.Errorf("VirusTotal error: %w", err)
		}

		log.Printf("VirusTotal: Analysis completed successfully!")
		return result, nil
	}

	return nil, NewTimeoutError("VirusTotal")
}