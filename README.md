# IPWD Platform

**Intelligent Phishing Website Detection Platform** - A comprehensive web application for detecting and analyzing phishing URLs using machine learning and multiple security APIs.

## Overview

IPWD Platform combines AI-powered phishing detection with real-time threat intelligence from multiple sources (VirusTotal, URLScan.io, WHOIS) to provide accurate URL safety assessments. The platform features user authentication, scan history tracking, detailed reporting, and a modern web interface.

## Technologies Used

### Backend (Go)
- **Go 1.24** with Gin framework
- **GORM** for database management (SQLite)
- **JWT** for authentication
- REST API with CORS support
- Integration with VirusTotal, URLScan.io, OpenAI, and WHOIS APIs

### ML Service (Python)
- **Python 3.11** with Flask
- **BERT** pre-trained model for phishing detection
- **PyTorch** and **Transformers** library
- Model: `ealvaradob/bert-finetuned-phishing`

### Frontend (Next.js)
- **Next.js 16** with React 19
- **TypeScript** for type safety
- **Tailwind CSS** for styling
- **Zustand** for state management
- **Framer Motion** for animations
- **Recharts** for data visualization

## Quick Start

### Prerequisites
- Docker and Docker Compose installed
- At least 4GB RAM available
- 10GB free disk space

### 1. Configure Environment

Copy the example environment file:
```bash
cp backend/.env.example backend/.env
```

Edit `backend/.env` with your API keys:
```env
PORT=8080
DATABASE_PATH=./ipwd.db
JWT_SECRET=your-super-secret-jwt-key-change-this
GIN_MODE=release

# Required API Keys
VIRUSTOTAL_API_KEY=your-virustotal-api-key
URLSCAN_API_KEY=your-urlscan-api-key
OPENAI_API_KEY=your-openai-api-key
WHOIS_API_KEY=your-whois-api-key

# ML Service (auto-configured in Docker)
ML_SERVICE_URL=http://localhost:5000

# Cache settings
ENABLE_SCAN_CACHE=true
CACHE_DURATION_HOURS=24
```

**Getting API Keys:**
- VirusTotal: https://www.virustotal.com/gui/join-us
- URLScan.io: https://urlscan.io/user/signup
- OpenAI: https://platform.openai.com/api-keys
- WHOIS: https://billing.whoisfreaks.com/login

### 2. Run with Docker

```bash
docker-compose up --build
```

This will start all three services:
- Frontend: http://localhost:3000
- Backend API: http://localhost:8080
- ML Service: http://localhost:5000

**Note**: First startup may take 1-2 minutes as the ML service downloads the BERT model (~440MB).

### 3. Access the Platform

Open your browser and navigate to http://localhost:3000

## Architecture

```
┌──────────────┐         ┌──────────────┐         ┌──────────────┐
│   Frontend   │────────▶│   Backend    │────────▶│  ML Service  │
│  (Next.js)   │         │     (Go)     │         │   (Python)   │
│  Port 3000   │         │  Port 8080   │         │  Port 5000   │
└──────────────┘         └──────────────┘         └──────────────┘
                                │
                                ▼
                         ┌──────────────┐
                         │   SQLite DB  │
                         │  + External  │
                         │     APIs     │
                         └──────────────┘
```

All services communicate through a Docker network with automatic service discovery and health checks.

## Development

For local development without Docker:

### Backend
```bash
cd backend
go run main.go
```

### ML Service
```bash
cd backend/ml-service
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```