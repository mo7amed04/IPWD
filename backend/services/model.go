package services

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

type MLModelService struct {
	baseURL    string
	httpClient *http.Client
}

func NewMLModelService(baseURL string) *MLModelService {
	if baseURL == "" {
		baseURL = "http://localhost:5000" // Default ML service URL
	}

	return &MLModelService{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// MLPrediction - Result from BERT model
type MLPrediction struct {
	URL                   string  `json:"url"`
	IsPhishing            bool    `json:"is_phishing"`
	IsLegitimate          bool    `json:"is_legitimate"`
	Confidence            float64 `json:"confidence"`
	PhishingProbability   float64 `json:"phishing_probability"`
	LegitimateProbability float64 `json:"legitimate_probability"`
	SafetyScore           int     `json:"safety_score"` // 0-10 scale
}

// HealthCheck - Check if ML service is running
func (ml *MLModelService) HealthCheck() error {
	resp, err := ml.httpClient.Get(ml.baseURL + "/health")
	if err != nil {
		return fmt.Errorf("ML service unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ML service unhealthy (status: %d)", resp.StatusCode)
	}

	return nil
}

// PredictURL - Analyze URL using BERT model
func (ml *MLModelService) PredictURL(urlToCheck string) (*MLPrediction, error) {
	// Check health first
	if err := ml.HealthCheck(); err != nil {
		return nil, NewUnavailableError("ML Model")
	}

	// Prepare request
	requestBody := map[string]string{
		"url": urlToCheck,
	}

	jsonData, err := json.Marshal(requestBody)
	if err != nil {
		return nil, err
	}

	// Make request to ML service
	resp, err := ml.httpClient.Post(
		ml.baseURL+"/predict",
		"application/json",
		bytes.NewBuffer(jsonData),
	)
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			return nil, NewTimeoutError("ML Model")
		}
		return nil, NewUnavailableError("ML Model")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == 429 {
		return nil, NewRateLimitError("ML Model")
	} else if resp.StatusCode == 503 {
		return nil, NewUnavailableError("ML Model")
	} else if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ML service error (status %d): %s", resp.StatusCode, string(body))
	}

	// Parse response
	var prediction MLPrediction
	if err := json.Unmarshal(body, &prediction); err != nil {
		return nil, fmt.Errorf("failed to parse ML response: %w", err)
	}

	log.Printf("ML Model Prediction: %s - IsPhishing=%v, Confidence=%.2f%%, SafetyScore=%d/10",
		urlToCheck, prediction.IsPhishing, prediction.Confidence*100, prediction.SafetyScore)

	return &prediction, nil
}

// PredictURLSafe - Predict with error handling (returns nil if service unavailable)
func (ml *MLModelService) PredictURLSafe(urlToCheck string) (*MLPrediction, error) {
	prediction, err := ml.PredictURL(urlToCheck)
	if err != nil {
		log.Printf("ML Model prediction failed: %v", err)
		return nil, err
	}
	return prediction, nil
}
