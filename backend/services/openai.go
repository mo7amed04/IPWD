package services

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/mo7amed04/ipwd-platform/backend/models"
)

type OpenAIService struct {
	apiKey     string
	httpClient *http.Client
}

func NewOpenAIService(apiKey string) *OpenAIService {
	return &OpenAIService{
		apiKey: apiKey,
		httpClient: &http.Client{
			Timeout: 45 * time.Second,
		},
	}
}

// CombinedAnalysis - Final verdict from OpenAI
type CombinedAnalysis struct {
	FinalVerdict   string `json:"final_verdict"`  // safe, low-risk, suspicious, dangerous
	SafetyScore    int    `json:"safety_score"`   // 1-10
	Recommendation string `json:"recommendation"` // detailed recommendation
	KeyFindings    string `json:"key_findings"`   // summary of what led to this verdict
}

// AnalysisInput - Input data for OpenAI analysis
type AnalysisInput struct {
	URL              string                   `json:"url"`
	VirusTotalResult *VTResult                `json:"virustotal_result,omitempty"`
	URLScanResult    *URLScanResultCondensed  `json:"urlscan_result,omitempty"`
	LocalScanResult  *LocalScanResult         `json:"local_scan_result,omitempty"`
	CommunityReports *models.ReportStatistics `json:"community_reports,omitempty"`
	MLPrediction     *MLPrediction            `json:"ml_prediction,omitempty"`
	DomainInfo       *DomainInfo              `json:"domain_info,omitempty"`
}

// AnalyzeCombinedResults - Send all scan results to OpenAI for comprehensive analysis
func (ai *OpenAIService) AnalyzeCombinedResults(input *AnalysisInput) (*CombinedAnalysis, error) {
	if ai.apiKey == "" {
		return nil, errors.New("OpenAI API key not configured")
	}

	// Prepare input data as JSON
	inputJSON, _ := json.MarshalIndent(input, "", "  ")

	prompt := fmt.Sprintf(`You are an elite cybersecurity analyst specializing in phishing detection and malware analysis.

	You have been given comprehensive scan results from multiple security sources for the following URL:

	%s

	ANALYSIS REQUIREMENTS:

	1. VIRUSTOTAL ANALYSIS (if available):
	- Pay CLOSE ATTENTION to ANY vendor flagging the URL as malicious
	- Even 1-2 vendors detecting malicious activity is a SERIOUS red flag
	- Consider the reputation of vendors
	- VirusTotal is a STRONG technical evidence source

	2. URLSCAN.IO ANALYSIS (if available):
	- Review page content and HTML structure for phishing indicators
	- Check for suspicious redirects, forms, or scripts
	- Analyze domain reputation, SSL certificate, and server location
	- URLScan is a STRONG technical evidence source

	3. ML MODEL PREDICTION (if available):
	- BERT-based phishing detection model
	- Is Phishing: %v
	- Confidence: %.0f%%
	- ML Safety Score: %d/10 (where 10=safest, 0=most dangerous)
	- ML models detect subtle phishing patterns
	- HOWEVER, ML results are ALWAYS WEAK evidence

	STRICT ML MODEL RULES (MUST FOLLOW):
	- NEVER treat the ML model result as strong evidence on its own
	- The ML result must only be used as a WEAK signal
	- The ML prediction can NEVER decrease the safety score below 7/10 unless at least ONE other non-ML evidence source is positive
	- If ML prediction is the ONLY evidence:
		• IGNORE the ML result completely
		• Final Safety Score MUST be 9-10/10
		• Final Verdict MUST be "safe"
		• Add the note: "ML prediction ignored due to lack of supporting evidence"

	4. COMMUNITY REPORTS (if available):
	- %d total reports from users
	- %d reports in the last 30 days
	- Categories: %v
	- Multiple community reports (5+) greatly increase suspicion
	- 2-4 reports = moderate concern
	- 1 report = weak signal
	- If reports exist for a well-known trusted website AND technical scans are clean, raise safety score appropriately

	5. CORRELATION & FINAL DECISION RULES:
	- Cross-reference ALL sources
	- Technical evidence (VirusTotal, URLScan, domain age, redirects) is PRIMARY
	- Community reports are MEDIUM weight
	- ML model is ALWAYS WEAK weight
	- If EITHER technical evidence OR community reports show threats → treat seriously
	- ML alone can NEVER decrease safety score
	- ML alone can NEVER change the verdict

	6. DOMAIN INFORMATION (if available):
	- Domain Age: %d days
	- Trust Score: %d/10
	- SSL Valid: %v
	- SSL Issuer: %s
	- Registrar: %s
	- Risk Indicators: %v
	- IMPORTANT: New domains (<30 days) are HIGH RISK for phishing
	- Expired/invalid SSL certificates are RED FLAGS
	- Domain trust score below 5/10 indicates concerning patterns
	- Privacy-protected WHOIS can hide malicious actors

	VERDICT GUIDELINES (SAFETY SCORE SCALE):
	- "safe" (9-10/10 safety): Clean across all sources OR ML-only detection (ML-only must ALWAYS be safe)
	- "low-risk" (6-8/10 safety): 1 community report OR minor technical concerns
	- "suspicious" (3-5/10 safety): Flagged by reputable vendors OR 2-4 community reports OR moderate phishing indicators
	- "dangerous" (0-2/10 safety): Confirmed malicious OR 5+ community reports OR strong multi-source evidence

	CRITICAL SCALE UNDERSTANDING:
	- 10/10 = Completely Safe (highest confidence in legitimacy)
	- 0/10 = Extremely Dangerous (highest confidence in threat)
	- This is a SAFETY score, not a risk score
	- Higher numbers mean SAFER, lower numbers mean MORE DANGEROUS

	OUTPUT REQUIREMENTS:
	Return EXACTLY this JSON format, with no extra text:

	{
	"final_verdict": "<safe|low-risk|suspicious|dangerous>",
	"safety_score": <integer 0-10, where 10 is SAFEST and 0 is MOST DANGEROUS>,
	"recommendation": "<2-3 sentence actionable recommendation>",
	"key_findings": "<2-3 sentence summary including community report info if available>"
	}
	`,
		string(inputJSON),
		getMLIsPhishing(input),
		getMLConfidence(input)*100,
		getMLSafetyScore(input),
		getCommunityReportCount(input),
		getRecentReportCount(input),
		getCommunityCategories(input),
		getDomainAge(input),
		getDomainTrustScore(input),
		getSSLValid(input),
		getSSLIssuer(input),
		getRegistrar(input),
		getDomainRiskIndicators(input),
	)

	requestBody := map[string]interface{}{
		"model": "gpt-4o", // Use full GPT-4 for better analysis
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": "You are an expert cybersecurity analyst. Analyze all provided data carefully and provide accurate threat assessments. Be conservative - it's better to flag a safe site as suspicious than to miss a real threat.",
			},
			{
				"role":    "user",
				"content": prompt,
			},
		},
		"temperature": 0.1, // Very low temperature for consistent, conservative analysis
		"max_tokens":  400,
	}

	jsonData, _ := json.Marshal(requestBody)

	req, err := http.NewRequest("POST", "https://api.openai.com/v1/chat/completions", bytes.NewBuffer(jsonData))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+ai.apiKey)

	res, err := ai.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, _ := io.ReadAll(res.Body)

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenAI API error (status %d): %s", res.StatusCode, string(body))
	}

	var openAIResponse struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}

	if err := json.Unmarshal(body, &openAIResponse); err != nil {
		return nil, err
	}

	if len(openAIResponse.Choices) == 0 {
		return nil, errors.New("no response from OpenAI")
	}

	// Parse the JSON response
	content := openAIResponse.Choices[0].Message.Content

	// Sometimes OpenAI wraps response in markdown code blocks, remove them
	content = removeMarkdownCodeBlocks(content)

	var analysis CombinedAnalysis
	if err := json.Unmarshal([]byte(content), &analysis); err != nil {
		log.Printf("Failed to parse OpenAI response: %v", err)
		log.Printf("Raw response: %s", content)
		return nil, fmt.Errorf("failed to parse OpenAI response: %w", err)
	}

	log.Printf("OpenAI Combined Analysis: Verdict=%s, SafetyScore=%d/10", analysis.FinalVerdict, analysis.SafetyScore)
	return &analysis, nil
}

// removeMarkdownCodeBlocks - Helper to clean OpenAI response
func removeMarkdownCodeBlocks(content string) string {
	// Remove ```json and ``` markers
	content = removePrefix(content, "```json")
	content = removePrefix(content, "```")
	content = removeSuffix(content, "```")
	return content
}

func removePrefix(s, prefix string) string {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):]
	}
	return s
}

func removeSuffix(s, suffix string) string {
	if len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)]
	}
	return s
}

// Helper functions to safely extract report statistics
func getCommunityReportCount(input *AnalysisInput) int {
	if input.CommunityReports != nil {
		return input.CommunityReports.TotalReports
	}
	return 0
}

func getRecentReportCount(input *AnalysisInput) int {
	if input.CommunityReports != nil {
		return input.CommunityReports.RecentReports
	}
	return 0
}

func getCommunityCategories(input *AnalysisInput) map[string]int {
	if input.CommunityReports != nil {
		return input.CommunityReports.Categories
	}
	return map[string]int{}
}

// Helper functions to safely extract ML prediction data
func getMLIsPhishing(input *AnalysisInput) bool {
	if input.MLPrediction != nil {
		return input.MLPrediction.IsPhishing
	}
	return false
}

func getMLConfidence(input *AnalysisInput) float64 {
	if input.MLPrediction != nil {
		return input.MLPrediction.Confidence
	}
	return 0.0
}

func getMLSafetyScore(input *AnalysisInput) int {
	if input.MLPrediction != nil {
		return input.MLPrediction.SafetyScore
	}
	return 0
}

// Helper functions to safely extract Domain Info data
func getDomainAge(input *AnalysisInput) int {
	if input.DomainInfo != nil {
		return input.DomainInfo.DomainAge
	}
	return 0
}

func getDomainTrustScore(input *AnalysisInput) int {
	if input.DomainInfo != nil {
		return input.DomainInfo.TrustScore
	}
	return 0
}

func getSSLValid(input *AnalysisInput) bool {
	if input.DomainInfo != nil && input.DomainInfo.SSLCertificate != nil {
		return input.DomainInfo.SSLCertificate.Valid
	}
	return false
}

func getSSLIssuer(input *AnalysisInput) string {
	if input.DomainInfo != nil && input.DomainInfo.SSLCertificate != nil {
		return input.DomainInfo.SSLCertificate.Issuer
	}
	return "N/A"
}

func getRegistrar(input *AnalysisInput) string {
	if input.DomainInfo != nil && input.DomainInfo.WhoisData != nil {
		return input.DomainInfo.WhoisData.Registrar
	}
	return "N/A"
}

func getDomainRiskIndicators(input *AnalysisInput) []string {
	if input.DomainInfo != nil {
		return input.DomainInfo.RiskIndicators
	}
	return []string{}
}