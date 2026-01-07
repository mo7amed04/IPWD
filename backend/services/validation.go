package services

import (
	"regexp"
	"strings"
	"unicode"
)

// ValidationError represents a validation error with field and message
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Error implements the error interface
func (e *ValidationError) Error() string {
	return e.Message
}

// ========================================
// EMAIL VALIDATION
// ========================================

// ValidateEmail performs comprehensive email validation
func ValidateEmail(email string) *ValidationError {
	// Check length
	if len(email) < 5 || len(email) > 254 {
		return &ValidationError{
			Field:   "email",
			Message: "Email must be between 5 and 254 characters",
		}
	}

	// Convert to lowercase for validation
	email = strings.ToLower(strings.TrimSpace(email))

	// RFC 5322 compliant email regex
	emailRegex := regexp.MustCompile(`^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)
	if !emailRegex.MatchString(email) {
		return &ValidationError{
			Field:   "email",
			Message: "Invalid email format",
		}
	}

	// Check for common disposable email domains (optional)
	disposableDomains := []string{
		"tempmail.com", "throwaway.email", "guerrillamail.com",
		"10minutemail.com", "mailinator.com", "trashmail.com",
		"yopmail.com", "fakeinbox.com", "spam4.me",
	}

	parts := strings.Split(email, "@")
	if len(parts) == 2 {
		domain := parts[1]
		for _, disposable := range disposableDomains {
			if domain == disposable {
				return &ValidationError{
					Field:   "email",
					Message: "Disposable email addresses are not allowed",
				}
			}
		}
	}

	// Check for consecutive dots
	if strings.Contains(email, "..") {
		return &ValidationError{
			Field:   "email",
			Message: "Email cannot contain consecutive dots",
		}
	}

	// Check if starts or ends with dot
	localPart := parts[0]
	if strings.HasPrefix(localPart, ".") || strings.HasSuffix(localPart, ".") {
		return &ValidationError{
			Field:   "email",
			Message: "Email local part cannot start or end with a dot",
		}
	}

	return nil
}

// NormalizeEmail normalizes an email address (lowercase and trim)
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ========================================
// PASSWORD VALIDATION
// ========================================

// ValidatePassword performs comprehensive password validation
func ValidatePassword(password string) *ValidationError {
	// Minimum length check
	if len(password) < 8 {
		return &ValidationError{
			Field:   "password",
			Message: "Password must be at least 8 characters long",
		}
	}

	// Maximum length check
	if len(password) > 128 {
		return &ValidationError{
			Field:   "password",
			Message: "Password must not exceed 128 characters",
		}
	}

	var (
		hasUpper   bool
		hasLower   bool
		hasNumber  bool
		hasSpecial bool
	)

	// Check for character types
	for _, char := range password {
		switch {
		case unicode.IsUpper(char):
			hasUpper = true
		case unicode.IsLower(char):
			hasLower = true
		case unicode.IsNumber(char):
			hasNumber = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char):
			hasSpecial = true
		}
	}

	// Build detailed error message
	var missing []string
	if !hasUpper {
		missing = append(missing, "uppercase letter")
	}
	if !hasLower {
		missing = append(missing, "lowercase letter")
	}
	if !hasNumber {
		missing = append(missing, "number")
	}
	if !hasSpecial {
		missing = append(missing, "special character (!@#$%^&*)")
	}

	if len(missing) > 0 {
		return &ValidationError{
			Field:   "password",
			Message: "Password must contain at least one " + strings.Join(missing, ", "),
		}
	}

	// Check for common weak passwords
	commonPasswords := []string{
		"password", "12345678", "qwerty123", "password123",
		"admin123", "letmein123", "welcome123", "abc12345",
		"password1", "123456789", "qwertyuiop", "1234567890",
	}

	lowerPassword := strings.ToLower(password)
	for _, weak := range commonPasswords {
		if lowerPassword == weak {
			return &ValidationError{
				Field:   "password",
				Message: "Password is too common. Please choose a stronger password",
			}
		}
	}

	// Check for sequential characters
	if hasSequentialChars(password) {
		return &ValidationError{
			Field:   "password",
			Message: "Password should not contain sequential characters (e.g., '123', 'abc')",
		}
	}

	return nil
}

// hasSequentialChars checks for obvious sequential patterns
func hasSequentialChars(s string) bool {
	s = strings.ToLower(s)

	// Check for 3+ sequential numbers
	sequences := []string{
		"0123", "1234", "2345", "3456", "4567", "5678", "6789",
		"9876", "8765", "7654", "6543", "5432", "4321", "3210",
	}

	for _, seq := range sequences {
		if strings.Contains(s, seq) {
			return true
		}
	}

	// Check for 3+ sequential letters
	letterSequences := []string{
		"abcd", "bcde", "cdef", "defg", "efgh", "fghi", "ghij",
		"hijk", "ijkl", "jklm", "klmn", "lmno", "mnop", "nopq",
		"dcba", "edcb", "fedc", "gfed", "hgfe", "ihgf", "jihg",
	}

	for _, seq := range letterSequences {
		if strings.Contains(s, seq) {
			return true
		}
	}

	return false
}

// ========================================
// USERNAME VALIDATION
// ========================================

// ValidateUsername performs username validation
func ValidateUsername(username string) *ValidationError {
	username = strings.TrimSpace(username)

	// Length check
	if len(username) < 3 {
		return &ValidationError{
			Field:   "username",
			Message: "Username must be at least 3 characters long",
		}
	}

	if len(username) > 30 {
		return &ValidationError{
			Field:   "username",
			Message: "Username must not exceed 30 characters",
		}
	}

	// Alphanumeric, underscore, and hyphen only
	usernameRegex := regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	if !usernameRegex.MatchString(username) {
		return &ValidationError{
			Field:   "username",
			Message: "Username can only contain letters, numbers, underscores, and hyphens",
		}
	}

	// Must start with a letter or number
	if !unicode.IsLetter(rune(username[0])) && !unicode.IsNumber(rune(username[0])) {
		return &ValidationError{
			Field:   "username",
			Message: "Username must start with a letter or number",
		}
	}

	// Check for profanity or offensive words (optional)
	bannedWords := []string{
		"admin", "root", "administrator", "moderator", "system",
		"support", "help", "api", "null", "undefined",
	}
	lowerUsername := strings.ToLower(username)
	for _, banned := range bannedWords {
		if lowerUsername == banned {
			return &ValidationError{
				Field:   "username",
				Message: "This username is reserved",
			}
		}
	}

	return nil
}

// NormalizeUsername normalizes a username (trim whitespace)
func NormalizeUsername(username string) string {
	return strings.TrimSpace(username)
}

// ========================================
// URL VALIDATION
// ========================================

// ValidateURL performs comprehensive URL validation for scanning
func ValidateURL(urlStr string) *ValidationError {
	// Trim whitespace
	urlStr = strings.TrimSpace(urlStr)

	// Check empty
	if urlStr == "" {
		return &ValidationError{
			Field:   "url",
			Message: "URL cannot be empty",
		}
	}

	// Length validation
	if len(urlStr) < 10 {
		return &ValidationError{
			Field:   "url",
			Message: "URL is too short (minimum 10 characters)",
		}
	}

	if len(urlStr) > 2048 {
		return &ValidationError{
			Field:   "url",
			Message: "URL is too long (maximum 2048 characters)",
		}
	}

	// Check if URL starts with http:// or https://
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		return &ValidationError{
			Field:   "url",
			Message: "URL must start with http:// or https://",
		}
	}

	// Check for localhost/private IPs (security risk)
	lowerURL := strings.ToLower(urlStr)
	forbiddenPatterns := []string{
		"localhost", "127.0.0.1", "0.0.0.0",
		"192.168.", "10.", "172.16.", "172.17.", "172.18.",
		"[::1]", "[::ffff:",
	}

	for _, pattern := range forbiddenPatterns {
		if strings.Contains(lowerURL, pattern) {
			return &ValidationError{
				Field:   "url",
				Message: "Cannot scan local or private IP addresses",
			}
		}
	}

	// Basic URL pattern validation with domain
	// Must have: protocol://domain.tld with optional path, query, fragment
	urlRegex := regexp.MustCompile(`^https?://[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}(:[0-9]{1,5})?(/.*)?$`)
	if !urlRegex.MatchString(urlStr) {
		return &ValidationError{
			Field:   "url",
			Message: "Invalid URL format. Must be a valid web address (e.g., https://example.com)",
		}
	}

	// Check for suspicious characters
	if strings.Contains(urlStr, " ") {
		return &ValidationError{
			Field:   "url",
			Message: "URL cannot contain spaces",
		}
	}

	// Check for multiple protocols (e.g., http://https://example.com)
	protocolCount := strings.Count(lowerURL, "http://") + strings.Count(lowerURL, "https://")
	if protocolCount > 1 {
		return &ValidationError{
			Field:   "url",
			Message: "URL contains multiple protocols",
		}
	}

	// Check for common typos in protocol
	if strings.HasPrefix(lowerURL, "hxxp://") || strings.HasPrefix(lowerURL, "hxxps://") {
		return &ValidationError{
			Field:   "url",
			Message: "Invalid protocol. Use http:// or https://",
		}
	}

	// Check minimum domain structure (must have at least one dot)
	// Extract domain part (between protocol and first /)
	protocolEnd := strings.Index(urlStr, "://") + 3
	pathStart := strings.Index(urlStr[protocolEnd:], "/")

	var domain string
	if pathStart == -1 {
		domain = urlStr[protocolEnd:]
	} else {
		domain = urlStr[protocolEnd : protocolEnd+pathStart]
	}

	// Remove port if exists
	if colonIndex := strings.Index(domain, ":"); colonIndex != -1 {
		domain = domain[:colonIndex]
	}

	// Domain must have at least one dot
	if !strings.Contains(domain, ".") {
		return &ValidationError{
			Field:   "url",
			Message: "URL must have a valid domain name (e.g., example.com)",
		}
	}

	// Check TLD (top-level domain)
	parts := strings.Split(domain, ".")
	tld := parts[len(parts)-1]

	if len(tld) < 2 {
		return &ValidationError{
			Field:   "url",
			Message: "Invalid top-level domain (TLD must be at least 2 characters)",
		}
	}

	return nil
}