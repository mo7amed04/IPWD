package services

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
)

// LocalScanHeuristics - simple scoring based on page structure & content
type LocalScanHeuristics struct {
	HasLoginForm        bool     `json:"has_login_form"`
	HasPasswordField    bool     `json:"has_password_field"`
	HasSuspiciousForms  bool     `json:"has_suspicious_forms"`
	SuspiciousKeywords  []string `json:"suspicious_keywords"`
	ExternalScriptCount int      `json:"external_script_count"`
	IframeCount         int      `json:"iframe_count"`
	OverallScore        int      `json:"overall_score"` // 0-10 heuristic score
}

// LocalScanResult - lightweight scanner result (Option A)
type LocalScanResult struct {
	URL           string              `json:"url"`
	FinalURL      string              `json:"final_url"`
	RedirectChain []string            `json:"redirect_chain"`
	Domain        string              `json:"domain"`
	IP            string              `json:"ip"`
	Country       string              `json:"country,omitempty"` // TODO: fill via GeoIP, currently empty
	StatusCode    int                 `json:"status_code"`
	Server        string              `json:"server"`
	ContentType   string              `json:"content_type"`
	ContentLength int64               `json:"content_length"`
	HTMLSnippet   string              `json:"html_snippet"`
	Title         string              `json:"title"`
	NumForms      int                 `json:"num_forms"`
	NumPassword   int                 `json:"num_password_fields"`
	NumScripts    int                 `json:"num_script_tags"`
	NumExtScripts int                 `json:"num_external_scripts"`
	NumIframes    int                 `json:"num_iframes"`
	Heuristics    LocalScanHeuristics `json:"heuristics"`
}

// LocalScannerService - performs fast, non-sandboxed HTTP-based scanning
type LocalScannerService struct {
	httpClient *http.Client
}

// NewLocalScannerService constructor
func NewLocalScannerService() *LocalScannerService {
	return &LocalScannerService{
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			// Default redirect handling; we override for chain collection
		},
	}
}

// ScanURL - perform a fast, lightweight scan of the URL
func (s *LocalScannerService) ScanURL(targetURL string) (*LocalScanResult, error) {
	log.Printf("LocalScanner: Starting scan for %s", targetURL)

	_, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	// Collect redirect chain
	redirectChain := []string{targetURL}

	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			redirectChain = append(redirectChain, req.URL.String())
			return nil
		},
	}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return nil, err
	}

	// Basic headers (no JS execution, no cookies needed)
	req.Header.Set("User-Agent", "IPWD-LightScanner/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	finalURL := resp.Request.URL.String()
	domain := resp.Request.URL.Hostname()
	statusCode := resp.StatusCode
	serverHeader := resp.Header.Get("Server")
	contentType := resp.Header.Get("Content-Type")
	contentLength := resp.ContentLength

	ip := resolveIP(domain)

	// Read up to 200KB and then truncate to 8000 chars, similar to urlscan
	const maxReadBytes = 200 * 1024
	limitedReader := io.LimitReader(resp.Body, maxReadBytes)
	rawHTMLBytes, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read body: %w", err)
	}
	rawHTML := string(rawHTMLBytes)

	htmlSnippet := rawHTML
	if len(htmlSnippet) > 8000 {
		htmlSnippet = htmlSnippet[:8000] + "\n... [truncated for analysis]"
	}

	// Parse HTML for structural features
	title, numForms, numPassword, numScripts, numExtScripts, numIframes, _ , heuristics := analyzeHTML(domain, rawHTML)

	result := &LocalScanResult{
		URL:           targetURL,
		FinalURL:      finalURL,
		RedirectChain: redirectChain,
		Domain:        domain,
		IP:            ip,
		// Country left empty here; can be filled with GeoIP service later
		StatusCode:    statusCode,
		Server:        serverHeader,
		ContentType:   contentType,
		ContentLength: contentLength,
		HTMLSnippet:   htmlSnippet,
		Title:         title,
		NumForms:      numForms,
		NumPassword:   numPassword,
		NumScripts:    numScripts,
		NumExtScripts: numExtScripts,
		NumIframes:    numIframes,
		Heuristics:    heuristics,
	}

	log.Printf("LocalScanner: Completed - Status=%d, Forms=%d, PwFields=%d, Scripts=%d, ExtScripts=%d, Iframes=%d, Score=%d/10",
		statusCode, numForms, numPassword, numScripts, numExtScripts, numIframes, heuristics.OverallScore)

	return result, nil
}

// resolveIP resolves the first IP address of the domain (best-effort)
func resolveIP(domain string) string {
	if domain == "" {
		return ""
	}
	ips, err := net.LookupIP(domain)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

// analyzeHTML parses HTML and extracts structural phishing-relevant features
func analyzeHTML(domain, html string) (title string, numForms, numPassword, numScripts, numExtScripts, numIframes int, suspiciousKeywords []string, heuristics LocalScanHeuristics) {
	heuristics = LocalScanHeuristics{
		SuspiciousKeywords: []string{},
	}

	if html == "" {
		return "", 0, 0, 0, 0, 0, nil, heuristics
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		log.Printf("LocalScanner: HTML parse error: %v", err)
		return "", 0, 0, 0, 0, 0, nil, heuristics
	}

	// Title
	title = strings.TrimSpace(doc.Find("title").First().Text())

	// Forms and password fields
	doc.Find("form").Each(func(i int, sel *goquery.Selection) {
		numForms++
		// Look for login-like forms
		action, _ := sel.Attr("action")
		if strings.Contains(strings.ToLower(action), "login") ||
			strings.Contains(strings.ToLower(action), "signin") {
			heuristics.HasLoginForm = true
		}
	})

	// Password fields
	doc.Find("input").Each(func(i int, sel *goquery.Selection) {
		t, _ := sel.Attr("type")
		if strings.ToLower(t) == "password" {
			numPassword++
		}
	})

	// Scripts
	doc.Find("script").Each(func(i int, sel *goquery.Selection) {
		numScripts++
		src, _ := sel.Attr("src")
		if src != "" {
			// External script if host differs from main domain
			u, err := url.Parse(src)
			if err == nil && u.Hostname() != "" && !sameOrSubdomain(u.Hostname(), domain) {
				numExtScripts++
			}
		}
	})

	// Iframes
	doc.Find("iframe").Each(func(i int, sel *goquery.Selection) {
		numIframes++
	})

	// Suspicious keywords in full HTML (case-insensitive)
	lowerHTML := strings.ToLower(html)
	keywords := []string{
		"login", "sign in", "verify your account", "update your account",
		"password", "bank", "credentials", "security alert", "urgent action",
		"confirm your identity", "paypal", "microsoft", "apple id", "office 365",
	}
	for _, kw := range keywords {
		if strings.Contains(lowerHTML, strings.ToLower(kw)) {
			suspiciousKeywords = append(suspiciousKeywords, kw)
		}
	}

	// Heuristic flags
	if numPassword > 0 {
		heuristics.HasPasswordField = true
	}
	if numForms > 0 && numPassword > 0 {
		heuristics.HasSuspiciousForms = true
	}
	heuristics.ExternalScriptCount = numExtScripts
	heuristics.IframeCount = numIframes
	heuristics.SuspiciousKeywords = suspiciousKeywords

	// Build a simple score 0-10
	score := 0
	if heuristics.HasLoginForm {
		score += 3
	}
	if heuristics.HasPasswordField {
		score += 3
	}
	if heuristics.HasSuspiciousForms {
		score += 2
	}
	if len(suspiciousKeywords) > 0 {
		score += 2
	}
	if numExtScripts > 5 {
		score += 1
	}
	if numIframes > 3 {
		score += 1
	}
	if score > 10 {
		score = 10
	}
	heuristics.OverallScore = score

	return title, numForms, numPassword, numScripts, numExtScripts, numIframes, suspiciousKeywords, heuristics
}

// sameOrSubdomain checks if childHost is the same as or a subdomain of parentDomain
func sameOrSubdomain(childHost, parentDomain string) bool {
	childHost = strings.ToLower(childHost)
	parentDomain = strings.ToLower(parentDomain)
	if childHost == parentDomain {
		return true
	}
	return strings.HasSuffix(childHost, "."+parentDomain)
}
