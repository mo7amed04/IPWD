package services

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

type DomainInfoService struct {
	whoisAPIKey string
	httpClient  *http.Client
}

func NewDomainInfoService(whoisAPIKey string) *DomainInfoService {
	return &DomainInfoService{
		whoisAPIKey: whoisAPIKey,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// =============================
// WhoisFreaks API Response Structures
// =============================

type WhoisFreaksResponse struct {
	DomainName            string            `json:"domain_name"`
	QueryTime             string            `json:"query_time"`
	CreateDate            string            `json:"create_date"`
	UpdateDate            string            `json:"update_date"`
	ExpiryDate            string            `json:"expiry_date"`
	DomainRegistrar       DomainRegistrar   `json:"domain_registrar"`
	Registrant            RegistrantContact `json:"registrant_contact"`
	AdministrativeContact AdminContact      `json:"administrative_contact"`
	TechnicalContact      TechContact       `json:"technical_contact"`
	NameServers           []string          `json:"name_servers"`
	DomainStatus          []string          `json:"domain_status"`
	WhoisServer           string            `json:"whois_server"`
}

type DomainRegistrar struct {
	RegistrarName string `json:"registrar_name"`
	RegistrarID   string `json:"registrar_id"`
	WhoisServer   string `json:"whois_server"`
	URL           string `json:"url"`
	IanaID        string `json:"iana_id"`
	Email         string `json:"email"`
}

type RegistrantContact struct {
	Name          string `json:"name"`
	Organization  string `json:"organization"`
	StreetAddress string `json:"street_address"`
	City          string `json:"city"`
	State         string `json:"state"`
	PostalCode    string `json:"postal_code"`
	Country       string `json:"country"`
	Email         string `json:"email"`
	Phone         string `json:"phone"`
	Fax           string `json:"fax"`
}

type AdminContact struct {
	Name         string `json:"name"`
	Organization string `json:"organization"`
	Country      string `json:"country"`
	Email        string `json:"email"`
}

type TechContact struct {
	Name         string `json:"name"`
	Organization string `json:"organization"`
	Country      string `json:"country"`
	Email        string `json:"email"`
}

// =============================
// SSL Certificate Structures
// =============================

type SSLCertificate struct {
	Valid              bool     `json:"valid"`
	ValidFrom          string   `json:"valid_from"`
	ValidTo            string   `json:"valid_to"`
	Issuer             string   `json:"issuer"`
	Subject            string   `json:"subject"`
	CommonName         string   `json:"common_name"`
	SANs               []string `json:"sans"`
	DaysUntilExpiry    int      `json:"days_until_expiry"`
	IsExpired          bool     `json:"is_expired"`
	IsSelfSigned       bool     `json:"is_self_signed"`
	IsWildcard         bool     `json:"is_wildcard"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	Version            int      `json:"version"`
}

// =============================
// Combined Domain Info Result
// =============================

type DomainInfo struct {
	Domain         string          `json:"domain"`
	WhoisData      *WhoisData      `json:"whois_data,omitempty"`
	SSLCertificate *SSLCertificate `json:"ssl_certificate,omitempty"`
	DomainAge      int             `json:"domain_age_days"`
	RiskIndicators []string        `json:"risk_indicators"`
	TrustScore     int             `json:"trust_score"`
}

type WhoisData struct {
	DomainName        string   `json:"domain_name"`
	Registrar         string   `json:"registrar"`
	CreatedDate       string   `json:"created_date"`
	ExpiresDate       string   `json:"expires_date"`
	UpdatedDate       string   `json:"updated_date"`
	DomainAge         int      `json:"domain_age_days"`
	Registrant        string   `json:"registrant"`
	RegistrantCountry string   `json:"registrant_country"`
	NameServers       []string `json:"name_servers"`
	Status            []string `json:"status"`
}

// GetWhoisData - Fetch WHOIS information from WhoisFreaks
func (ds *DomainInfoService) GetWhoisData(domain string) (*WhoisData, error) {
	if ds.whoisAPIKey == "" {
		return nil, NewInvalidKeyError("WhoisFreaks")
	}

	domain = cleanDomain(domain)

	apiURL := fmt.Sprintf("https://api.whoisfreaks.com/v1.0/whois?apiKey=%s&whois=live&domainName=%s",
		ds.whoisAPIKey, domain)

	log.Printf("WHOIS: Fetching data for domain: %s", domain)

	resp, err := ds.httpClient.Get(apiURL)
	if err != nil {
		if strings.Contains(err.Error(), "timeout") {
			return nil, NewTimeoutError("WhoisFreaks")
		}
		return nil, NewUnavailableError("WhoisFreaks")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == 429 {
		return nil, NewRateLimitError("WhoisFreaks")
	} else if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, NewInvalidKeyError("WhoisFreaks")
	} else if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("WhoisFreaks API error (status %d): %s", resp.StatusCode, string(body))
	}

	var whoisResp WhoisFreaksResponse
	if err := json.Unmarshal(body, &whoisResp); err != nil {
		return nil, fmt.Errorf("failed to parse WHOIS response: %w", err)
	}

	// Calculate domain age
	domainAge := 0
	var createdDate time.Time

	if whoisResp.CreateDate != "" {
		formats := []string{
			"2006-01-02T15:04:05Z",
			"2006-01-02T15:04:05.000Z",
			"2006-01-02 15:04:05",
			"2006-01-02",
			time.RFC3339,
		}

		for _, format := range formats {
			if parsed, err := time.Parse(format, whoisResp.CreateDate); err == nil {
				createdDate = parsed
				domainAge = int(time.Since(createdDate).Hours() / 24)
				break
			}
		}
	}

	registrantName := whoisResp.Registrant.Organization
	if registrantName == "" {
		registrantName = whoisResp.Registrant.Name
	}

	whoisData := &WhoisData{
		DomainName:        whoisResp.DomainName,
		Registrar:         whoisResp.DomainRegistrar.RegistrarName,
		CreatedDate:       whoisResp.CreateDate,
		ExpiresDate:       whoisResp.ExpiryDate,
		UpdatedDate:       whoisResp.UpdateDate,
		DomainAge:         domainAge,
		Registrant:        registrantName,
		RegistrantCountry: whoisResp.Registrant.Country,
		NameServers:       whoisResp.NameServers,
		Status:            whoisResp.DomainStatus,
	}

	log.Printf("WHOIS: Retrieved data - Age: %d days, Registrar: %s, Country: %s",
		domainAge, whoisData.Registrar, whoisData.RegistrantCountry)

	return whoisData, nil
}

// GetSSLCertificate - Check SSL certificate
func (ds *DomainInfoService) GetSSLCertificate(domain string) (*SSLCertificate, error) {
	domain = cleanDomain(domain)
	domain = "www." + domain

	log.Printf("SSL Check: Examining certificate for domain: %s", domain)

	conn, err := tls.Dial("tcp", domain+":443", &tls.Config{
		InsecureSkipVerify: false,
	})
	if err != nil {
		log.Printf("SSL Check: Failed to connect - %v", err)
		if strings.Contains(err.Error(), "timeout") {
			return nil, NewTimeoutError("SSL Certificate Check")
		}
		return nil, fmt.Errorf("failed to establish SSL connection: %w", err)
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found")
	}

	cert := certs[0]

	daysUntilExpiry := int(time.Until(cert.NotAfter).Hours() / 24)
	isExpired := time.Now().After(cert.NotAfter)
	isSelfSigned := cert.Issuer.String() == cert.Subject.String()
	isWildcard := strings.HasPrefix(cert.Subject.CommonName, "*.")
	valid := !isExpired && !isSelfSigned && time.Now().After(cert.NotBefore)

	sslCert := &SSLCertificate{
		Valid:              valid,
		ValidFrom:          cert.NotBefore.Format("2006-01-02"),
		ValidTo:            cert.NotAfter.Format("2006-01-02"),
		Issuer:             cert.Issuer.CommonName,
		Subject:            cert.Subject.String(),
		CommonName:         cert.Subject.CommonName,
		SANs:               cert.DNSNames,
		DaysUntilExpiry:    daysUntilExpiry,
		IsExpired:          isExpired,
		IsSelfSigned:       isSelfSigned,
		IsWildcard:         isWildcard,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		Version:            cert.Version,
	}

	log.Printf("SSL Check: Certificate valid=%v, expires in %d days, issuer=%s",
		valid, daysUntilExpiry, cert.Issuer.CommonName)

	return sslCert, nil
}

// GetDomainInfo - Combined analysis
func (ds *DomainInfoService) GetDomainInfo(urlStr string) (*DomainInfo, error) {
	domain := cleanDomain(urlStr)

	log.Printf("Domain Info: Starting comprehensive analysis for %s", domain)

	domainInfo := &DomainInfo{
		Domain:         domain,
		RiskIndicators: []string{},
		TrustScore:     10,
	}

	whoisData, err := ds.GetWhoisData(domain)
	if err != nil {
		log.Printf("WHOIS error: %v (continuing without WHOIS data)", err)
		domainInfo.RiskIndicators = append(domainInfo.RiskIndicators, "WHOIS data unavailable")
		domainInfo.TrustScore -= 1
	} else {
		domainInfo.WhoisData = whoisData
		domainInfo.DomainAge = whoisData.DomainAge
	}

	sslCert, err := ds.GetSSLCertificate(domain)
	if err != nil {
		log.Printf("SSL error: %v (continuing without SSL data)", err)
		domainInfo.RiskIndicators = append(domainInfo.RiskIndicators, "No valid SSL certificate")
		domainInfo.TrustScore -= 3
	} else {
		domainInfo.SSLCertificate = sslCert
	}

	domainInfo.analyzeRiskIndicators()

	log.Printf("Domain Info: Analysis complete - TrustScore=%d/10, RiskIndicators=%d",
		domainInfo.TrustScore, len(domainInfo.RiskIndicators))

	return domainInfo, nil
}

// analyzeRiskIndicators - Evaluate trust factors
func (di *DomainInfo) analyzeRiskIndicators() {
	if di.WhoisData != nil {
		if di.DomainAge < 30 {
			di.RiskIndicators = append(di.RiskIndicators, "Domain registered less than 30 days ago")
			di.TrustScore -= 3
		} else if di.DomainAge < 180 {
			di.RiskIndicators = append(di.RiskIndicators, "Domain less than 6 months old")
			di.TrustScore -= 2
		} else if di.DomainAge > 365*5 {
			di.TrustScore = min(10, di.TrustScore+1)
		}

		if di.WhoisData.ExpiresDate != "" {
			formats := []string{
				"2006-01-02T15:04:05Z",
				"2006-01-02T15:04:05.000Z",
				"2006-01-02 15:04:05",
				"2006-01-02",
				time.RFC3339,
			}

			for _, format := range formats {
				expiresDate, err := time.Parse(format, di.WhoisData.ExpiresDate)
				if err == nil {
					daysUntilExpiry := int(time.Until(expiresDate).Hours() / 24)
					if daysUntilExpiry < 30 {
						di.RiskIndicators = append(di.RiskIndicators, "Domain expires soon")
						di.TrustScore -= 1
					}
					break
				}
			}
		}

		highRiskCountries := map[string]bool{
			"CN": true,
			"RU": true,
			"NG": true,
			"PK": true,
			"IN": true,
		}

		if highRiskCountries[di.WhoisData.RegistrantCountry] {
			di.RiskIndicators = append(di.RiskIndicators,
				fmt.Sprintf("Registered in high-risk country: %s", di.WhoisData.RegistrantCountry))
			di.TrustScore -= 2
		}

		registrantLower := strings.ToLower(di.WhoisData.Registrant)
		if strings.Contains(registrantLower, "privacy") ||
			strings.Contains(registrantLower, "whoisguard") ||
			strings.Contains(registrantLower, "protected") ||
			strings.Contains(registrantLower, "redacted") {
			di.RiskIndicators = append(di.RiskIndicators, "WHOIS privacy protection enabled")
			di.TrustScore -= 1
		}

		if di.WhoisData.Registrant == "" || di.WhoisData.Registrant == "N/A" {
			di.RiskIndicators = append(di.RiskIndicators, "Registrant information hidden")
			di.TrustScore -= 1
		}
	}

	if di.SSLCertificate != nil {
		if di.SSLCertificate.IsExpired {
			di.RiskIndicators = append(di.RiskIndicators, "SSL certificate has expired")
			di.TrustScore -= 4
		} else if di.SSLCertificate.DaysUntilExpiry < 30 {
			di.RiskIndicators = append(di.RiskIndicators, "SSL certificate expires soon")
			di.TrustScore -= 2
		}

		if di.SSLCertificate.IsSelfSigned {
			di.RiskIndicators = append(di.RiskIndicators, "Self-signed SSL certificate")
			di.TrustScore -= 3
		}

		trustedIssuers := []string{
			"Let's Encrypt",
			"DigiCert",
			"Sectigo",
			"GoDaddy",
			"GlobalSign",
			"Comodo",
			"Entrust",
			"GeoTrust",
			"Thawte",
			"RapidSSL",
		}

		isTrustedIssuer := false
		for _, issuer := range trustedIssuers {
			if strings.Contains(di.SSLCertificate.Issuer, issuer) {
				isTrustedIssuer = true
				break
			}
		}

		if !isTrustedIssuer && di.SSLCertificate.Issuer != "" {
			di.RiskIndicators = append(di.RiskIndicators, "Unknown SSL certificate issuer")
			di.TrustScore -= 1
		}
	}

	if di.TrustScore < 0 {
		di.TrustScore = 0
	}
	if di.TrustScore > 10 {
		di.TrustScore = 10
	}
}

func cleanDomain(urlStr string) string {
	urlStr = strings.TrimPrefix(urlStr, "http://")
	urlStr = strings.TrimPrefix(urlStr, "https://")
	urlStr = strings.TrimPrefix(urlStr, "www.")

	if idx := strings.Index(urlStr, "/"); idx != -1 {
		urlStr = urlStr[:idx]
	}

	if idx := strings.Index(urlStr, ":"); idx != -1 {
		urlStr = urlStr[:idx]
	}

	return urlStr
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
