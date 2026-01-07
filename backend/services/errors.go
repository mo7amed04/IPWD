package services

import (
	"fmt"
)

// ServiceError represents a service-specific error
type ServiceError struct {
	Service     string
	ErrorType   string
	Message     string
	UserMessage string
	StatusCode  int
}

func (e *ServiceError) Error() string {
	return fmt.Sprintf("[%s] %s: %s", e.Service, e.ErrorType, e.Message)
}

// Error type constants
const (
	ErrorTypeRateLimit   = "rate_limit"
	ErrorTypeUnavailable = "unavailable"
	ErrorTypeTimeout     = "timeout"
	ErrorTypeInvalidKey  = "invalid_key"
	ErrorTypeNotFound    = "not_found"
)

// Common error constructors
func NewRateLimitError(service string) *ServiceError {
	return &ServiceError{
		Service:     service,
		ErrorType:   ErrorTypeRateLimit,
		Message:     "API rate limit exceeded",
		UserMessage: fmt.Sprintf("%s API rate limit reached. Please try again in a few minutes.", service),
		StatusCode:  429,
	}
}

func NewUnavailableError(service string) *ServiceError {
	return &ServiceError{
		Service:     service,
		ErrorType:   ErrorTypeUnavailable,
		Message:     "Service unavailable",
		UserMessage: fmt.Sprintf("%s service is temporarily unavailable. Analysis will continue with other sources.", service),
		StatusCode:  503,
	}
}

func NewTimeoutError(service string) *ServiceError {
	return &ServiceError{
		Service:     service,
		ErrorType:   ErrorTypeTimeout,
		Message:     "Request timeout",
		UserMessage: fmt.Sprintf("%s service timed out. Analysis will continue with other sources.", service),
		StatusCode:  504,
	}
}

func NewInvalidKeyError(service string) *ServiceError {
	return &ServiceError{
		Service:     service,
		ErrorType:   ErrorTypeInvalidKey,
		Message:     "Invalid API key",
		UserMessage: fmt.Sprintf("%s API key is invalid or missing. Please check configuration.", service),
		StatusCode:  401,
	}
}

func NewNotFoundError(service string) *ServiceError {
	return &ServiceError{
		Service:     service,
		ErrorType:   ErrorTypeNotFound,
		Message:     "Resource not found",
		UserMessage: fmt.Sprintf("%s could not find the requested resource.", service),
		StatusCode:  404,
	}
}