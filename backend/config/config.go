package config

import (
	"os"
)

type Config struct {
	Port             string
	DatabasePath     string
	JWTSecret        string
	VirusTotalAPIKey string
}

func LoadConfig() *Config {
	return &Config{
		Port:             getEnv("PORT", "8080"),
		DatabasePath:     getEnv("DATABASE_PATH", "./ipwd.db"),
		JWTSecret:        getEnv("JWT_SECRET", ""),
		VirusTotalAPIKey: getEnv("VIRUSTOTAL_API_KEY", ""),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
