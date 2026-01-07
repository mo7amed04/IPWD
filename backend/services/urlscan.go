package services

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

type URLScanService struct {
	apiKey     string
	httpClient *http.Client
}

func NewURLScanService(apiKey string) *URLScanService {
	return &URLScanService{
		apiKey: apiKey,
		httpClient: &http.Client{
			Timeout: 45 * time.Second,
		},
	}
}

// URLScanSubmitResponse - Response from POST /scan
type URLScanSubmitResponse struct {
	Message string `json:"message"`
	UUID    string `json:"uuid"`
	Result  string `json:"result"`
	API     string `json:"api"`
}

// URLScanResult - Condensed essential data from urlscan.io for OpenAI
type URLScanResultCondensed struct {
	URL         string          `json:"url"`
	Domain      string          `json:"domain"`
	IP          string          `json:"ip"`
	Country     string          `json:"country"`
	Server      string          `json:"server"`
	PageContent string          `json:"page_content"` // HTML content of the page (truncated)
	Verdicts    URLScanVerdicts `json:"verdicts"`
	Stats       URLScanStats    `json:"stats"`
	Lists       URLScanLists    `json:"lists"`
	Page        URLScanPageInfo `json:"page"`
	Meta        URLScanMeta     `json:"meta"`
}

type URLScanVerdicts struct {
	Overall   URLScanVerdict `json:"overall"`
	URLScan   URLScanVerdict `json:"urlscan"`
	Engines   URLScanVerdict `json:"engines"`
	Community URLScanVerdict `json:"community"`
}

type URLScanVerdict struct {
	Score      int      `json:"score"`
	Malicious  bool     `json:"malicious"`
	Categories []string `json:"categories,omitempty"`
}

type URLScanStats struct {
	MaliciousRequests int `json:"maliciousRequests"`
	TotalRequests     int `json:"totalRequests"`
	IPv6Percentage    int `json:"ipv6Percentage"`
	UniqueDomains     int `json:"uniqueDomains"`
}

type URLScanLists struct {
	IPs       []string `json:"ips"`
	Countries []string `json:"countries"`
	Hashes    []string `json:"hashes"`
}

type URLScanPageInfo struct {
	Domain     string `json:"domain"`
	Title      string `json:"title"`
	Server     string `json:"server"`
	StatusCode string `json:"status"`
}

type URLScanMeta struct {
	Processors URLScanProcessors `json:"processors"`
}

type URLScanProcessors struct {
	Malicious []string `json:"malicious,omitempty"`
	Phishing  []string `json:"phishing,omitempty"`
}

// Full API response structure (only used for parsing, not sending to OpenAI)
type URLScanFullResponse struct {
	Page struct {
		URL        string `json:"url"`
		Domain     string `json:"domain"`
		IP         string `json:"ip"`
		Country    string `json:"country"`
		Server     string `json:"server"`
		Title      string `json:"title"`
		StatusCode string `json:"status"`
	} `json:"page"`
	Data struct {
		Requests []struct {
			Request struct {
				RequestID string `json:"requestId"`
				Method    string `json:"method"`
			} `json:"request"`
			Response struct {
				Response struct {
					Status   int    `json:"status"`
					MimeType string `json:"mimeType"`
				} `json:"response"`
				DataLength int `json:"dataLength"`
			} `json:"response"`
		} `json:"requests"`
		Console []struct {
			Message struct {
				Level string `json:"level"`
				Text  string `json:"text"`
			} `json:"message"`
		} `json:"console"`
		Cookies []struct {
			Name   string `json:"name"`
			Value  string `json:"value"`
			Domain string `json:"domain"`
		} `json:"cookies"`
		Globals []struct {
			Prop string `json:"prop"`
			Type string `json:"type"`
		} `json:"globals"`
	} `json:"data"`
	Lists struct {
		IPs       []string `json:"ips"`
		Countries []string `json:"countries"`
		Hashes    []string `json:"hashes"`
		Domains   []string `json:"domains"`
		URLs      []string `json:"urls"`
	} `json:"lists"`
	Stats struct {
		MaliciousRequests int `json:"maliciousRequests"`
		TotalRequests     int `json:"totalRequests"`
		IPv6Percentage    int `json:"ipv6Percentage"`
		UniqueDomains     int `json:"uniqueDomains"`
	} `json:"stats"`
	Meta struct {
		Processors struct {
			Malicious []string `json:"malicious"`
			Phishing  []string `json:"phishing"`
		} `json:"processors"`
	} `json:"meta"`
	Task struct {
		UUID       string    `json:"uuid"`
		Time       time.Time `json:"time"`
		URL        string    `json:"url"`
		Visibility string    `json:"visibility"`
		Method     string    `json:"method"`
		Source     string    `json:"source"`
		Tags       []string  `json:"tags"`
	} `json:"task"`
	Verdicts URLScanVerdicts `json:"verdicts"`
}

// OpenAI Analysis Result
type URLScanAIAnalysis struct {
	Classification string `json:"classification"` // malicious, suspicious, benign
	RiskScore      int    `json:"riskScore"`      // 1-10
	Summary        string `json:"summary"`        // two-sentence explanation
}

// Final Result combining urlscan
type URLScanResult struct {
	RawData *URLScanResultCondensed `json:"raw_data"`
}

// SubmitScan - Submit URL to urlscan.io
func (us *URLScanService) SubmitScan(urlToScan string, visibility string) (string, error) {
	if us.apiKey == "" {
		return "", errors.New("urlscan.io API key not configured")
	}

	apiURL := "https://urlscan.io/api/v1/scan/"

	payload := map[string]interface{}{
		"url":        urlToScan,
		"visibility": visibility, // "public" or "private"
	}

	jsonData, _ := json.Marshal(payload)

	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return "", err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("API-Key", us.apiKey)

	res, err := us.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(res.Body)

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("urlscan.io API error (status %d): %s", res.StatusCode, string(body))
	}

	var response URLScanSubmitResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return "", err
	}

	log.Printf("URLScan: Submitted successfully (UUID: %s)", response.UUID)
	return response.UUID, nil
}

// GetPageContent - Fetch the actual HTML content of the scanned page
func (us *URLScanService) GetPageContent(uuid string) (string, error) {
	// URLScan provides DOM content at /dom/ endpoint
	domURL := fmt.Sprintf("https://urlscan.io/dom/%s/", uuid)

	req, _ := http.NewRequest("GET", domURL, nil)
	// DOM endpoint doesn't require API key for public scans

	res, err := us.httpClient.Do(req)
	if err != nil {
		log.Printf("Warning: Failed to fetch page content: %v", err)
		return "", err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		log.Printf("Warning: DOM endpoint returned status %d", res.StatusCode)
		return "", fmt.Errorf("status %d", res.StatusCode)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}

	htmlContent := string(body)

	// Truncate HTML to first 8000 characters to keep costs reasonable
	// This is enough to capture headers, meta tags, and initial content
	if len(htmlContent) > 8000 {
		htmlContent = htmlContent[:8000] + "\n... [truncated for analysis]"
	}

	log.Printf("URLScan: Fetched page content (%d chars, truncated to %d)", len(body), len(htmlContent))
	return htmlContent, nil
}

// GetScanResult - Get scan result by UUID
func (us *URLScanService) GetScanResult(uuid string) (*URLScanResultCondensed, error) {
	apiURL := fmt.Sprintf("https://urlscan.io/api/v1/result/%s/", uuid)

	req, _ := http.NewRequest("GET", apiURL, nil)
	req.Header.Set("API-Key", us.apiKey)

	res, err := us.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(res.Body)

	if res.StatusCode == http.StatusNotFound {
		return nil, errors.New("scan still processing")
	}

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("urlscan.io API error (status %d): %s", res.StatusCode, string(body))
	}

	var fullResponse URLScanFullResponse
	if err := json.Unmarshal(body, &fullResponse); err != nil {
		return nil, err
	}

	// Fetch the actual HTML content
	pageContent, err := us.GetPageContent(uuid)
	if err != nil {
		log.Printf("Warning: Could not fetch page content: %v", err)
		pageContent = "[Page content unavailable]"
	}

	// Extract only essential data
	condensed := &URLScanResultCondensed{
		URL:         fullResponse.Page.URL,
		Domain:      fullResponse.Page.Domain,
		IP:          fullResponse.Page.IP,
		Country:     fullResponse.Page.Country,
		Server:      fullResponse.Page.Server,
		PageContent: pageContent, // Add the HTML content
		Verdicts:    fullResponse.Verdicts,
		Stats: URLScanStats{
			MaliciousRequests: fullResponse.Stats.MaliciousRequests,
			TotalRequests:     fullResponse.Stats.TotalRequests,
			IPv6Percentage:    fullResponse.Stats.IPv6Percentage,
			UniqueDomains:     fullResponse.Stats.UniqueDomains,
		},
		Lists: URLScanLists{
			IPs:       fullResponse.Lists.IPs,
			Countries: fullResponse.Lists.Countries,
			Hashes:    fullResponse.Lists.Hashes,
		},
		Page: URLScanPageInfo{
			Domain:     fullResponse.Page.Domain,
			Title:      fullResponse.Page.Title,
			Server:     fullResponse.Page.Server,
			StatusCode: fullResponse.Page.StatusCode,
		},
		Meta: URLScanMeta{
			Processors: URLScanProcessors{
				Malicious: fullResponse.Meta.Processors.Malicious,
				Phishing:  fullResponse.Meta.Processors.Phishing,
			},
		},
	}

	return condensed, nil
}

// ScanAndWaitForResult - Submit scan and wait for completion
func (us *URLScanService) ScanAndWaitForResult(urlToScan string, maxRetries int) (*URLScanResultCondensed, error) {
	if us.apiKey == "" {
		return nil, NewInvalidKeyError("URLScan")
	}

	log.Printf("URLScan: Submitting URL for scan - %s", urlToScan)

	// Submit scan (private visibility for faster processing)
	uuid, err := us.SubmitScan(urlToScan, "private")
	if err != nil {
		if strings.Contains(err.Error(), "status 429") {
			return nil, NewRateLimitError("URLScan")
		} else if strings.Contains(err.Error(), "status 401") || strings.Contains(err.Error(), "status 403") {
			return nil, NewInvalidKeyError("URLScan")
		} else if strings.Contains(err.Error(), "timeout") {
			return nil, NewTimeoutError("URLScan")
		}
		return nil, NewUnavailableError("URLScan")
	}

	log.Printf("URLScan: Scan submitted, waiting for results (max %d retries)...", maxRetries)

	// Wait and retry with adaptive delays
	delay := 10 * time.Second

	for i := 0; i < maxRetries; i++ {
		log.Printf("URLScan: Retry %d/%d (waiting %v)...", i+1, maxRetries, delay)
		time.Sleep(delay)

		result, err := us.GetScanResult(uuid)
		if err != nil {
			if err.Error() == "scan still processing" {
				// Increase delay slightly
				delay = delay + 5*time.Second
				if delay > 20*time.Second {
					delay = 20 * time.Second
				}
				continue
			}
			if strings.Contains(err.Error(), "status 429") {
				return nil, NewRateLimitError("URLScan")
			}
			return nil, fmt.Errorf("URLScan error: %w", err)
		}

		log.Printf("URLScan: Scan completed successfully!")
		return result, nil
	}

	return nil, NewTimeoutError("URLScan")
}