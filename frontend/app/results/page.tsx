'use client'

import { useEffect, useState, useRef } from 'react'
import { motion } from 'framer-motion'
import { 
  AlertCircle, 
  CheckCircle, 
  AlertTriangle, 
  Info, 
  Clock, 
  Globe, 
  ArrowLeft, 
  Shield, 
  Brain, 
  Search as SearchIcon, 
  Server, 
  Map, 
  FileText, 
  Eye,
  Download,
  Loader2
} from 'lucide-react'
import Link from 'next/link'
import jsPDF from 'jspdf'
import autoTable from 'jspdf-autotable'

// =============================
// All Interface Definitions
// =============================

interface ServiceWarning {
  service: string
  type: string
  message: string
  user_message: string
}

interface VirusTotalStats {
  malicious: number
  suspicious: number
  harmless: number
  undetected: number
  total_scans: number
}

interface URLScanVerdicts {
  overall: {
    score: number
    malicious: boolean
    categories?: string[]
  }
  urlscan: {
    score: number
    malicious: boolean
  }
  engines: {
    score: number
    malicious: boolean
  }
  community: {
    score: number
    malicious: boolean
  }
}

interface URLScanStats {
  maliciousRequests: number
  totalRequests: number
  ipv6Percentage: number
  uniqueDomains: number
}

interface URLScanPageInfo {
  domain: string
  title: string
  server: string
  status: string
}

interface URLScanResult {
  raw_data: {
    url: string
    domain: string
    ip: string
    country: string
    server: string
    verdicts: URLScanVerdicts
    stats: URLScanStats
    page: URLScanPageInfo
  }
}

interface CombinedAnalysis {
  final_verdict: string
  safety_score: number
  recommendation: string
  key_findings: string
}

interface ReportStatistics {
  domain: string
  total_reports: number
  recent_reports: number
  categories: { [key: string]: number }
}

interface MLPrediction {
  url: string
  is_phishing: boolean
  is_legitimate: boolean
  confidence: number
  phishing_probability: number
  legitimate_probability: number
  safety_score: number
}

interface WhoisData {
  domain_name: string
  registrar: string
  created_date: string
  expires_date: string
  domain_age_days: number
  registrant: string
  registrant_country: string
  name_servers: string[]
  status: string[]
}

interface SSLCertificate {
  valid: boolean
  valid_from: string
  valid_to: string
  issuer: string
  common_name: string
  sans: string[]
  days_until_expiry: number
  is_expired: boolean
  is_self_signed: boolean
  is_wildcard: boolean
}

interface DomainInfo {
  domain: string
  whois_data?: WhoisData
  ssl_certificate?: SSLCertificate
  domain_age_days: number
  risk_indicators: string[]
  trust_score: number
}

interface ScanResult {
  url: string
  is_phishing: boolean
  confidence: number
  risk_level: string
  scan_date?: string
  virustotal_stats?: VirusTotalStats
  urlscan_stats?: URLScanResult
  combined_analysis?: CombinedAnalysis
  report_stats?: ReportStatistics
  ml_prediction?: MLPrediction
  domain_info?: DomainInfo
  warnings?: ServiceWarning[]
  is_cached?: boolean
  cache_age?: string
}

// =============================
// Format Scan Result Function
// =============================

const formatScanResult = (data: any): ScanResult => {
  // Check if data is from database (historical scan) by checking for database-specific fields
  const isHistoricalData = data.id !== undefined && data.scan_date !== undefined

  if (isHistoricalData) {
    // Parse risk indicators from JSON string
    let riskIndicators: string[] = []
    if (data.domain_risk_indicators) {
      try {
        riskIndicators = JSON.parse(data.domain_risk_indicators)
      } catch (e) {
        console.error('Failed to parse risk indicators:', e)
      }
    }

    // Parse service warnings from JSON string
    let warnings: ServiceWarning[] = []
    if (data.service_warnings) {
      try {
        warnings = JSON.parse(data.service_warnings)
        console.log('Parsed warnings from history:', warnings)
      } catch (e) {
        console.error('Failed to parse service warnings:', e)
      }
    }

    // Format historical database data to match display format
    const formattedResult: ScanResult = {
      url: data.url || '',
      is_phishing: data.is_phishing || false,
      confidence: data.confidence || 0,
      risk_level: data.risk_level || 'Unknown',
      scan_date: data.scan_date || '',
      warnings: warnings,
      
      // Combined Analysis
      combined_analysis: {
        final_verdict: data.final_verdict || 'unknown',
        safety_score: data.safety_score || 0,
        recommendation: data.recommendation || 'No recommendation available.',
        key_findings: data.key_findings || 'No key findings available.',
      },
    }

    // Add VirusTotal stats if available
    if (data.vt_total_scans && data.vt_total_scans > 0) {
      formattedResult.virustotal_stats = {
        malicious: data.vt_malicious || 0,
        suspicious: data.vt_suspicious || 0,
        harmless: data.vt_harmless || 0,
        undetected: data.vt_undetected || 0,
        total_scans: data.vt_total_scans || 0,
      }
    }

    // Add URLScan stats if available
    if (data.urlscan_domain) {
      formattedResult.urlscan_stats = {
        raw_data: {
          url: data.url || '',
          domain: data.urlscan_domain || '',
          ip: data.urlscan_ip || '',
          country: data.urlscan_country || '',
          server: data.urlscan_server || '',
          verdicts: {
            overall: {
              score: data.urlscan_score || 0,
              malicious: data.urlscan_malicious || false,
              categories: [],
            },
            urlscan: {
              score: 0,
              malicious: false,
            },
            engines: {
              score: 0,
              malicious: false,
            },
            community: {
              score: 0,
              malicious: false,
            },
          },
          stats: {
            maliciousRequests: data.urlscan_malicious_req || 0,
            totalRequests: data.urlscan_total_req || 0,
            uniqueDomains: 0,
            ipv6Percentage: 0,
          },
          page: {
            domain: data.urlscan_domain || '',
            title: data.urlscan_page_title || '',
            server: data.urlscan_server || '',
            status: '',
          },
        },
      }
    }

    // Add Report Stats if available
    if (data.report_total_reports && data.report_total_reports > 0) {
      formattedResult.report_stats = {
        domain: data.report_domain || '',
        total_reports: data.report_total_reports || 0,
        recent_reports: data.report_recent_reports || 0,
        categories: {},
      }
    }

    // Add ML Prediction if available
    if (data.ml_confidence && data.ml_confidence > 0) {
      formattedResult.ml_prediction = {
        url: data.url,
        is_phishing: data.ml_is_phishing || false,
        is_legitimate: !data.ml_is_phishing,
        confidence: data.ml_confidence || 0,
        phishing_probability: data.ml_is_phishing ? data.ml_confidence : 1 - data.ml_confidence,
        legitimate_probability: data.ml_is_phishing ? 1 - data.ml_confidence : data.ml_confidence,
        safety_score: data.ml_safety_score || 0,
      }
    }

    // Add Domain Info if available
    if (data.domain_age || data.domain_trust_score) {
      formattedResult.domain_info = {
        domain: extractDomain(data.url),
        domain_age_days: data.domain_age || 0,
        trust_score: data.domain_trust_score || 0,
        risk_indicators: riskIndicators,
      }

      // Add WHOIS data if available
      if (data.domain_registrar || data.domain_created_date) {
        formattedResult.domain_info.whois_data = {
          domain_name: extractDomain(data.url),
          registrar: data.domain_registrar || '',
          created_date: data.domain_created_date || '',
          expires_date: data.domain_expires_date || '',
          domain_age_days: data.domain_age || 0,
          registrant: data.domain_registrant || '',
          registrant_country: data.domain_country || '',
          name_servers: [],
          status: [],
        }
      }

      // Add SSL Certificate data if available
      if (data.ssl_issuer) {
        formattedResult.domain_info.ssl_certificate = {
          valid: data.ssl_valid || false,
          valid_from: data.ssl_valid_from || '',
          valid_to: data.ssl_valid_to || '',
          issuer: data.ssl_issuer || '',
          common_name: data.ssl_common_name || '',
          sans: [],
          days_until_expiry: data.ssl_expiry_days || 0,
          is_expired: data.ssl_is_expired || false,
          is_self_signed: data.ssl_is_self_signed || false,
          is_wildcard: data.ssl_is_wildcard || false,
        }
      }
    }

    return formattedResult
  }

  // Data is already in correct format (from new scan)
  // Just ensure all required fields exist
  return {
    url: data.url || '',
    is_phishing: data.is_phishing || false,
    confidence: data.confidence || 0,
    risk_level: data.risk_level || 'Unknown',
    virustotal_stats: data.virustotal_stats,
    urlscan_stats: data.urlscan_stats,
    combined_analysis: data.combined_analysis,
    report_stats: data.report_stats,
    ml_prediction: data.ml_prediction,
    domain_info: data.domain_info,
    warnings: data.warnings || [],
    is_cached: data.is_cached || false,
    cache_age: data.cache_age || '',
  }
}

// =============================
// Component
// =============================

export default function ResultsPage() {
  const [result, setResult] = useState<ScanResult | null>(null)
  const [exportingPDF, setExportingPDF] = useState(false)
  const contentRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    const storedResult = sessionStorage.getItem('scanResult')
    if (storedResult) {
      const parsedResult = JSON.parse(storedResult)
      
      // Convert database format to display format if needed
      const formattedResult = formatScanResult(parsedResult)
      setResult(formattedResult)
    }
  }, [])

  // =============================
  // PDF Export Function
  // =============================
  const exportToPDF = async () => {
    if (!result) return

    setExportingPDF(true)

    try {
      const pdf = new jsPDF({
        orientation: 'portrait',
        unit: 'mm',
        format: 'a4',
      })

      const pageWidth = pdf.internal.pageSize.getWidth()
      const pageHeight = pdf.internal.pageSize.getHeight()
      const margin = 15
      const contentWidth = pageWidth - 2 * margin
      let yPosition = 20

      // Helper function to check if we need a new page
      const checkPageBreak = (neededSpace: number) => {
        if (yPosition + neededSpace > pageHeight - 20) {
          pdf.addPage()
          yPosition = 20
          return true
        }
        return false
      }

      // Helper function to add section title
      const addSectionTitle = (title: string, color: [number, number, number] = [30, 64, 175]) => {
        checkPageBreak(15)
        pdf.setFontSize(16)
        pdf.setFont('helvetica', 'bold')
        pdf.setTextColor(color[0], color[1], color[2])
        pdf.text(title, margin, yPosition)
        yPosition += 10
      }

      // Helper function to add text content
      const addText = (text: string, fontSize: number = 10, isBold: boolean = false) => {
        pdf.setFontSize(fontSize)
        pdf.setFont('helvetica', isBold ? 'bold' : 'normal')
        pdf.setTextColor(60, 60, 60)
        
        const lines = pdf.splitTextToSize(text, contentWidth)
        for (const line of lines) {
          checkPageBreak(7)
          pdf.text(line, margin, yPosition)
          yPosition += 7
        }
      }

      // ============ HEADER ============
      pdf.setFillColor(37, 99, 235)
      pdf.rect(0, 0, pageWidth, 40, 'F')
      
      pdf.setFontSize(24)
      pdf.setFont('helvetica', 'bold')
      pdf.setTextColor(255, 255, 255)
      pdf.text('IPWD Security Report', pageWidth / 2, 20, { align: 'center' })
      
      pdf.setFontSize(10)
      pdf.setFont('helvetica', 'normal')
      pdf.text(new Date().toLocaleString(), pageWidth / 2, 30, { align: 'center' })

      yPosition = 50

      // ============ SCANNED URL ============
      addSectionTitle('Scanned URL', [37, 99, 235])
      pdf.setFontSize(9)
      pdf.setFont('helvetica', 'normal')
      pdf.setTextColor(100, 100, 100)
      const urlLines = pdf.splitTextToSize(result.url, contentWidth)
      for (const line of urlLines) {
        checkPageBreak(6)
        pdf.text(line, margin, yPosition)
        yPosition += 6
      }
      yPosition += 5

      // ============ COMBINED ANALYSIS ============
      if (result.combined_analysis) {
        addSectionTitle('Security Assessment', [37, 99, 235])

        // Safety Score
        checkPageBreak(25)
        pdf.setFontSize(12)
        pdf.setFont('helvetica', 'bold')
        pdf.setTextColor(60, 60, 60)
        pdf.text(`Safety Score: ${result.combined_analysis.safety_score}/10`, margin, yPosition)
        yPosition += 8

        // Draw safety score bar
        const barWidth = contentWidth
        const scoreWidth = (result.combined_analysis.safety_score / 10) * barWidth
        
        pdf.setFillColor(229, 231, 235)
        pdf.rect(margin, yPosition, barWidth, 8, 'F')
        
        let scoreColor: [number, number, number] = [34, 197, 94]
        if (result.combined_analysis.safety_score < 3) scoreColor = [239, 68, 68]
        else if (result.combined_analysis.safety_score < 6) scoreColor = [234, 179, 8]
        else if (result.combined_analysis.safety_score < 9) scoreColor = [59, 130, 246]
        
        pdf.setFillColor(scoreColor[0], scoreColor[1], scoreColor[2])
        pdf.rect(margin, yPosition, scoreWidth, 8, 'F')
        yPosition += 15

        // Risk Level
        pdf.setFontSize(10)
        pdf.setFont('helvetica', 'bold')
        pdf.text(`Risk Level: ${result.risk_level}`, margin, yPosition)
        yPosition += 10

        // Recommendation
        addText('Recommendation:', 11, true)
        yPosition += 2
        addText(result.combined_analysis.recommendation)
        yPosition += 5

        // Key Findings
        addText('Key Findings:', 11, true)
        yPosition += 2
        addText(result.combined_analysis.key_findings)
        yPosition += 10
      }

      // ============ VIRUSTOTAL STATS ============
      if (result.virustotal_stats && result.virustotal_stats.total_scans > 0) {
        addSectionTitle('VirusTotal Analysis', [37, 99, 235])
        
        autoTable(pdf, {
          startY: yPosition,
          head: [['Category', 'Count']],
          body: [
            ['Malicious', result.virustotal_stats.malicious.toString()],
            ['Suspicious', result.virustotal_stats.suspicious.toString()],
            ['Harmless', result.virustotal_stats.harmless.toString()],
            ['Undetected', result.virustotal_stats.undetected.toString()],
            ['Total Scans', result.virustotal_stats.total_scans.toString()],
          ],
          theme: 'striped',
          headStyles: { fillColor: [37, 99, 235], textColor: 255 },
          margin: { left: margin, right: margin },
          tableWidth: contentWidth,
        })
        
        yPosition = (pdf as any).lastAutoTable.finalY + 10
      }

      // ============ URLSCAN STATS ============
      if (result.urlscan_stats?.raw_data) {
        checkPageBreak(30)
        addSectionTitle('URLScan.io Analysis', [147, 51, 234])
        
        const urlscanData = result.urlscan_stats.raw_data
        
        // Truncate long page titles
        const pageTitle = urlscanData.page.title || 'N/A'
        const truncatedTitle = pageTitle.length > 60 ? pageTitle.substring(0, 57) + '...' : pageTitle
        
        autoTable(pdf, {
          startY: yPosition,
          head: [['Property', 'Value']],
          body: [
            ['Domain', urlscanData.domain],
            ['IP Address', urlscanData.ip],
            ['Country', urlscanData.country],
            ['Server', urlscanData.server || 'N/A'],
            ['Page Title', truncatedTitle],
            ['Overall Score', urlscanData.verdicts.overall.score.toString()],
            ['Malicious Requests', urlscanData.stats.maliciousRequests.toString()],
            ['Total Requests', urlscanData.stats.totalRequests.toString()],
            ['Malicious Status', urlscanData.verdicts.overall.malicious ? 'MALICIOUS' : 'CLEAN'],
          ],
          theme: 'striped',
          headStyles: { fillColor: [147, 51, 234], textColor: 255 },
          margin: { left: margin, right: margin },
          tableWidth: contentWidth,
          columnStyles: {
            0: { cellWidth: 50, fontStyle: 'bold' },
            1: { cellWidth: 'auto' }
          },
          styles: {
            fontSize: 9,
            cellPadding: 3,
            overflow: 'linebreak',
            cellWidth: 'wrap'
          }
        })
        
        yPosition = (pdf as any).lastAutoTable.finalY + 10
      }

      // ============ ML PREDICTION ============
      if (result.ml_prediction) {
        checkPageBreak(30)
        addSectionTitle('Machine Learning Detection', [16, 185, 129])
        
        autoTable(pdf, {
          startY: yPosition,
          head: [['Metric', 'Value']],
          body: [
            ['Classification', result.ml_prediction.is_phishing ? 'PHISHING' : 'LEGITIMATE'],
            ['Confidence', `${(result.ml_prediction.confidence * 100).toFixed(1)}%`],
            ['Phishing Probability', `${(result.ml_prediction.phishing_probability * 100).toFixed(1)}%`],
            ['Legitimate Probability', `${(result.ml_prediction.legitimate_probability * 100).toFixed(1)}%`],
            ['Safety Score', `${result.ml_prediction.safety_score}/10`],
          ],
          theme: 'striped',
          headStyles: { fillColor: [16, 185, 129], textColor: 255 },
          margin: { left: margin, right: margin },
          tableWidth: contentWidth,
        })
        
        yPosition = (pdf as any).lastAutoTable.finalY + 10
      }

      // ============ DOMAIN INFO ============
      if (result.domain_info) {
        checkPageBreak(30)
        addSectionTitle('Domain Intelligence', [6, 182, 212])
        
        pdf.setFontSize(10)
        pdf.setFont('helvetica', 'bold')
        pdf.text(`Trust Score: ${result.domain_info.trust_score}/10`, margin, yPosition)
        yPosition += 10

        // WHOIS Data
        if (result.domain_info.whois_data) {
          const whoisData = result.domain_info.whois_data
          
          autoTable(pdf, {
            startY: yPosition,
            head: [['WHOIS Information', 'Details']],
            body: [
              ['Domain Age', `${Math.floor(result.domain_info.domain_age_days / 365)} years, ${result.domain_info.domain_age_days % 365} days`],
              ['Registered', new Date(whoisData.created_date).toLocaleDateString()],
              ['Expires', new Date(whoisData.expires_date).toLocaleDateString()],
              ['Registrar', whoisData.registrar || 'N/A'],
              ['Registrant', whoisData.registrant || 'Private'],
              ['Country', whoisData.registrant_country || 'N/A'],
            ],
            theme: 'striped',
            headStyles: { fillColor: [6, 182, 212], textColor: 255 },
            margin: { left: margin, right: margin },
            tableWidth: contentWidth,
          })
          
          yPosition = (pdf as any).lastAutoTable.finalY + 10
        }

        // SSL Certificate
        if (result.domain_info.ssl_certificate) {
          checkPageBreak(30)
          const ssl = result.domain_info.ssl_certificate
          
          autoTable(pdf, {
            startY: yPosition,
            head: [['SSL Certificate', 'Details']],
            body: [
              ['Status', ssl.valid ? 'VALID' : 'INVALID'],
              ['Issuer', ssl.issuer],
              ['Common Name', ssl.common_name],
              ['Valid From', ssl.valid_from],
              ['Valid To', ssl.valid_to],
              ['Days Until Expiry', ssl.days_until_expiry.toString()],
              ['Self-Signed', ssl.is_self_signed ? 'Yes' : 'No'],
              ['Wildcard', ssl.is_wildcard ? 'Yes' : 'No'],
            ],
            theme: 'striped',
            headStyles: { fillColor: [6, 182, 212], textColor: 255 },
            margin: { left: margin, right: margin },
            tableWidth: contentWidth,
          })
          
          yPosition = (pdf as any).lastAutoTable.finalY + 10
        }
      }

      // ============ WARNINGS ============
      if (result.warnings && result.warnings.length > 0) {
        checkPageBreak(20)
        addSectionTitle('Service Warnings', [234, 179, 8])
        
        result.warnings.forEach(warning => {
          checkPageBreak(15)
          pdf.setFontSize(10)
          pdf.setFont('helvetica', 'bold')
          pdf.setTextColor(146, 64, 14)
          pdf.text(`⚠ ${warning.service}`, margin, yPosition)
          yPosition += 6
          
          pdf.setFontSize(9)
          pdf.setFont('helvetica', 'normal')
          pdf.setTextColor(80, 80, 80)
          const messageLines = pdf.splitTextToSize(warning.user_message, contentWidth - 5)
          for (const line of messageLines) {
            checkPageBreak(5)
            pdf.text(line, margin + 2, yPosition)
            yPosition += 5
          }
          yPosition += 5
        })
      }

      // ============ FOOTER ON ALL PAGES ============
      const pageCount = pdf.getNumberOfPages()
      for (let i = 1; i <= pageCount; i++) {
        pdf.setPage(i)
        pdf.setFontSize(8)
        pdf.setTextColor(150, 150, 150)
        pdf.text(
          `Page ${i} of ${pageCount} | Generated by IPWD | ${new Date().toLocaleDateString()}`,
          pageWidth / 2,
          pageHeight - 10,
          { align: 'center' }
        )
      }

      // Generate filename
      const domain = extractDomain(result.url)
      const timestamp = new Date().toISOString().split('T')[0]
      const filename = `IPWD-Report-${domain}-${timestamp}.pdf`

      // Save PDF
      pdf.save(filename)

      console.log('PDF exported successfully!')
    } catch (error) {
      console.error('Error exporting PDF:', error)
      alert('Failed to export PDF. Please try again.')
    } finally {
      setExportingPDF(false)
    }
  }

  if (!result) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    )
  }

  const getVerdictBg = (verdict: string) => {
    switch (verdict) {
      case 'safe':
        return 'bg-green-50 border-green-300'
      case 'low-risk':
        return 'bg-blue-50 border-blue-300'
      case 'suspicious':
        return 'bg-yellow-50 border-yellow-300'
      case 'dangerous':
        return 'bg-red-50 border-red-300'
      default:
        return 'bg-gray-50 border-gray-300'
    }
  }

  const hasVirusTotal = result.virustotal_stats && result.virustotal_stats.total_scans > 0
  const hasURLScan = result.urlscan_stats?.raw_data

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-purple-50">
      <motion.div 
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 0.5 }}
        className="container mx-auto px-4 py-12"
      >
        {/* Back Button */}
        <motion.div
          initial={{ x: -20, opacity: 0 }}
          animate={{ x: 0, opacity: 1 }}
          transition={{ delay: 0.2 }}
          className="mb-8"
        >
          <Link 
            href="/scan"
            className="inline-flex items-center gap-2 text-blue-600 hover:text-blue-700 font-medium transition-colors"
          >
            <ArrowLeft size={20} />
            Scan Another URL
          </Link>
        </motion.div>

        {/* Content to be exported - wrapped in ref */}
        <div ref={contentRef}>
          {/* Header */}
          <motion.div 
            initial={{ y: -20, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            transition={{ delay: 0.3, duration: 0.5 }}
            className="text-center mb-12"
          >
            <div className="inline-flex items-center justify-center w-20 h-20 bg-gradient-to-br from-blue-600 to-purple-600 rounded-2xl mb-6 shadow-lg">
              <Shield className="text-white" size={40} />
            </div>
            <h1 className="text-4xl font-bold bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent mb-4">
              Scan Results
            </h1>
            <p className="text-lg text-gray-600 max-w-2xl mx-auto">
              Comprehensive multi-source analysis of your scanned URL
            </p>
          </motion.div>

          <div className="max-w-6xl mx-auto space-y-6">
            {/* Combined Analysis Section */}
            {result.combined_analysis && (
              <motion.div
                initial={{ y: 20, opacity: 0 }}
                animate={{ y: 0, opacity: 1 }}
                transition={{ delay: 0.4 }}
                className={`relative overflow-hidden rounded-3xl p-8 border-2 ${getVerdictBg(result.combined_analysis.final_verdict)}`}
              >
                <div className="absolute inset-0 opacity-5">
                  <div className="absolute inset-0" style={{
                    backgroundImage: 'radial-gradient(circle, currentColor 1px, transparent 1px)',
                    backgroundSize: '20px 20px'
                  }}></div>
                </div>

                <div className="relative z-10">
                  <div className="flex items-start gap-4 mb-6">
                    <div className={`p-4 rounded-2xl ${
                      result.combined_analysis.final_verdict === 'safe' || result.combined_analysis.final_verdict === 'low-risk'
                        ? 'bg-green-200' 
                        : result.combined_analysis.final_verdict === 'suspicious'
                        ? 'bg-yellow-200'
                        : 'bg-red-200'
                    }`}>
                      {result.combined_analysis.final_verdict === 'safe' || result.combined_analysis.final_verdict === 'low-risk' ? (
                        <CheckCircle className="text-green-700" size={32} />
                      ) : result.combined_analysis.final_verdict === 'suspicious' ? (
                        <AlertTriangle className="text-yellow-700" size={32} />
                      ) : (
                        <AlertCircle className="text-red-700" size={32} />
                      )}
                    </div>
                    <div className="flex-1">
                      <h2 className={`text-3xl font-bold mb-2 ${
                        result.combined_analysis.final_verdict === 'safe' ? 'text-green-900' :
                        result.combined_analysis.final_verdict === 'low-risk' ? 'text-blue-900' :
                        result.combined_analysis.final_verdict === 'suspicious' ? 'text-yellow-900' :
                        'text-red-900'
                      }`}>
                        {result.combined_analysis.final_verdict === 'safe' && '✅ URL is Safe'}
                        {result.combined_analysis.final_verdict === 'low-risk' && 'ℹ️ Low Risk Detected'}
                        {result.combined_analysis.final_verdict === 'suspicious' && '⚠️ Suspicious Activity'}
                        {result.combined_analysis.final_verdict === 'dangerous' && '🚨 Dangerous URL'}
                      </h2>
                      <p className={`text-lg mb-4 ${
                        result.combined_analysis.final_verdict === 'safe' ? 'text-green-700' :
                        result.combined_analysis.final_verdict === 'low-risk' ? 'text-blue-700' :
                        result.combined_analysis.final_verdict === 'suspicious' ? 'text-yellow-700' :
                        'text-red-700'
                      }`}>
                        Safety Score: {result.combined_analysis.safety_score}/10
                      </p>
                    </div>
                  </div>

                  {/* URL Display */}
                  <div className="bg-white/60 backdrop-blur-sm rounded-xl p-4 mb-6 border border-gray-200">
                    <p className="text-sm font-medium text-gray-600 mb-1">Scanned URL:</p>
                    <p className="text-gray-900 break-all font-mono text-sm">{result.url}</p>
                  </div>

                  {/* Quick Stats */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                    <div className="bg-white/80 backdrop-blur-sm rounded-xl p-4 border border-gray-200">
                      <div className="flex items-center gap-2 mb-2">
                        <Clock className="text-purple-600" size={18} />
                        <p className="text-sm font-medium text-gray-600">Scan Time</p>
                      </div>
                      <p className="text-2xl font-bold text-gray-900">
                        {result.is_cached ? (`Cached (${result.cache_age})`) : (
                          result.scan_date 
                            ? new Date(result.scan_date).toLocaleString()
                            : 'Just now'
                        )}
                      </p>
                    </div>

                    <div className="bg-white/80 backdrop-blur-sm rounded-xl p-4 border border-gray-200">
                      <div className="flex items-center gap-2 mb-2">
                        <Shield className="text-blue-600" size={18} />
                        <p className="text-sm font-medium text-gray-600">Sources</p>
                      </div>
                      <p className="text-2xl font-bold text-gray-900">
                        {[
                          hasVirusTotal,
                          hasURLScan,
                          result.ml_prediction !== undefined && result.ml_prediction !== null,
                          result.domain_info !== undefined && result.domain_info !== null,
                          result.report_stats !== undefined && result.report_stats !== null && result.report_stats.total_reports > 0
                        ].filter(Boolean).length}
                      </p>
                    </div>

                    <div className="bg-white/80 backdrop-blur-sm rounded-xl p-4 border border-gray-200">
                      <div className="flex items-center gap-2 mb-2">
                        <AlertTriangle className="text-orange-600" size={18} />
                        <p className="text-sm font-medium text-gray-600">Risk Level</p>
                      </div>
                      <p className={`text-2xl font-bold ${
                        result.risk_level === 'High' ? 'text-red-600' :
                        result.risk_level === 'Medium' ? 'text-yellow-600' :
                        result.risk_level === 'Low' ? 'text-blue-600' :
                        'text-green-600'
                      }`}>
                        {result.risk_level}
                      </p>
                    </div>
                  </div>

                  {/* Recommendation */}
                  <div className="bg-white/80 backdrop-blur-sm rounded-xl p-6 border border-gray-200">                  
                    <h3 className="font-bold text-gray-900 mb-3 flex items-center gap-2">
                      <Info size={20} />
                      Recommendation
                    </h3>
                    <p className="text-gray-700 leading-relaxed whitespace-pre-line">
                      {result.combined_analysis.recommendation}
                    </p>
                  </div>
                </div>
              </motion.div>
            )}

            {/* Service Warnings Section */}
            {result.warnings && result.warnings.length > 0 && (
              <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.5 }}
                className="bg-yellow-50 border-2 border-yellow-300 rounded-3xl p-6"
              >
                <div className="flex items-start gap-3 mb-4">
                  <AlertTriangle className="text-yellow-600 flex-shrink-0 mt-1" size={24} />
                  <div>
                    <h3 className="text-lg font-bold text-yellow-900 mb-2">
                      Service Availability Notices
                    </h3>
                    <p className="text-sm text-yellow-800">
                      Some security services encountered issues. Results are based on available data.
                    </p>
                  </div>
                </div>

                <div className="space-y-3">
                  {result.warnings.map((warning, index) => (
                    <div
                      key={index}
                      className={`rounded-xl p-4 border-2 ${
                        warning.type === 'rate_limit'
                          ? 'bg-orange-50 border-orange-300'
                          : warning.type === 'invalid_key'
                          ? 'bg-red-50 border-red-300'
                          : 'bg-gray-50 border-gray-300'
                      }`}
                    >
                      <div className="flex items-start gap-3">
                        <div className="flex-shrink-0">
                          {warning.type === 'rate_limit' && (
                            <div className="w-8 h-8 bg-orange-200 rounded-lg flex items-center justify-center">
                              <Clock className="text-orange-700" size={16} />
                            </div>
                          )}
                          {warning.type === 'invalid_key' && (
                            <div className="w-8 h-8 bg-red-200 rounded-lg flex items-center justify-center">
                              <AlertCircle className="text-red-700" size={16} />
                            </div>
                          )}
                          {(warning.type === 'unavailable' || warning.type === 'timeout') && (
                            <div className="w-8 h-8 bg-gray-200 rounded-lg flex items-center justify-center">
                              <Info className="text-gray-700" size={16} />
                            </div>
                          )}
                        </div>
                        <div className="flex-1">
                          <p className="font-semibold text-gray-900 text-sm mb-1">
                            {warning.service}
                          </p>
                          <p className="text-sm text-gray-700">
                            {warning.user_message}
                          </p>
                          {warning.type === 'rate_limit' && (
                            <p className="text-xs text-gray-600 mt-2">
                              💡 Tip: Rate limits typically reset within an hour. Try again later for complete results.
                            </p>
                          )}
                          {warning.type === 'invalid_key' && (
                            <p className="text-xs text-gray-600 mt-2">
                              ⚙️ Configuration issue. Please contact support if this persists.
                            </p>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </motion.div>
            )}

            {/* Grid Layout for Detailed Results */}
            <div className={`grid grid-cols-1 gap-6 ${
              hasVirusTotal && hasURLScan 
                ? 'lg:grid-cols-2' 
                : 'lg:grid-cols-1 mx-auto'
            }`}>
              {/* VirusTotal Analysis */}
              {hasVirusTotal && (
                <motion.div
                  initial={{ opacity: 0, y: 20 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: 0.5 }}
                  className="bg-white rounded-3xl p-8 shadow-lg border border-gray-100"
                >
                  <div className="flex items-center gap-3 mb-6">
                    <div className="w-12 h-12 bg-gradient-to-br from-blue-600 to-blue-700 rounded-xl flex items-center justify-center">
                      <Shield className="text-white" size={24} />
                    </div>
                    <div>
                      <h3 className="text-xl font-bold text-gray-900">
                        VirusTotal Analysis
                      </h3>
                      <p className="text-sm text-gray-600">
                        {result.virustotal_stats!.total_scans} security vendors
                      </p>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-4 mb-6">
                    <div className="text-center bg-red-50 rounded-xl p-4">
                      <p className="text-3xl font-bold text-red-600">
                        {result.virustotal_stats!.malicious}
                      </p>
                      <p className="text-sm font-medium text-gray-700 mt-1">Malicious</p>
                    </div>

                    <div className="text-center bg-yellow-50 rounded-xl p-4">
                      <p className="text-3xl font-bold text-yellow-600">
                        {result.virustotal_stats!.suspicious}
                      </p>
                      <p className="text-sm font-medium text-gray-700 mt-1">Suspicious</p>
                    </div>

                    <div className="text-center bg-green-50 rounded-xl p-4">
                      <p className="text-3xl font-bold text-green-600">
                        {result.virustotal_stats!.harmless}
                      </p>
                      <p className="text-sm font-medium text-gray-700 mt-1">Harmless</p>
                    </div>

                    <div className="text-center bg-gray-50 rounded-xl p-4">
                      <p className="text-3xl font-bold text-gray-600">
                        {result.virustotal_stats!.undetected}
                      </p>
                      <p className="text-sm font-medium text-gray-700 mt-1">Undetected</p>
                    </div>
                  </div>

                  <div className="w-full bg-gray-200 rounded-full h-3 overflow-hidden">
                    <div 
                      className="h-full bg-gradient-to-r from-red-500 to-red-600 rounded-full transition-all duration-500"
                      style={{ 
                        width: `${((result.virustotal_stats!.malicious + result.virustotal_stats!.suspicious) / result.virustotal_stats!.total_scans * 100)}%` 
                      }}
                    ></div>
                  </div>
                  <p className="text-center text-sm text-gray-500 mt-2">
                    Detection Rate: {result.virustotal_stats!.malicious + result.virustotal_stats!.suspicious} / {result.virustotal_stats!.total_scans}
                  </p>
                </motion.div>
              )}

              {/* URLScan.io Analysis */}
              {hasURLScan && (
                <motion.div
                  initial={{ opacity: 0, y: 20 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ delay: hasVirusTotal ? 0.6 : 0.5 }}
                  className="bg-white rounded-3xl p-8 shadow-lg border border-gray-100"
                >
                  <div className="flex items-center gap-3 mb-6">
                    <div className="w-12 h-12 bg-gradient-to-br from-purple-600 to-purple-700 rounded-xl flex items-center justify-center">
                      <SearchIcon className="text-white" size={24} />
                    </div>
                    <div>
                      <h3 className="text-xl font-bold text-gray-900">
                        URLScan.io Analysis
                      </h3>
                      <p className="text-sm text-gray-600">
                        Live scan + page inspection
                      </p>
                    </div>
                  </div>

                  {/* Page Info */}
                  <div className="space-y-3 mb-6">
                    <div className="flex items-start gap-2 text-sm">
                      <Globe className="text-blue-600 flex-shrink-0 mt-0.5" size={16} />
                      <div>
                        <span className="font-medium text-gray-700">Domain:</span>
                        <span className="text-gray-600 ml-2">{result.urlscan_stats!.raw_data.domain}</span>
                      </div>
                    </div>
                    <div className="flex items-start gap-2 text-sm">
                      <Server className="text-purple-600 flex-shrink-0 mt-0.5" size={16} />
                      <div>
                        <span className="font-medium text-gray-700">Server:</span>
                        <span className="text-gray-600 ml-2">{result.urlscan_stats!.raw_data.server || 'N/A'}</span>
                      </div>
                    </div>
                    <div className="flex items-start gap-2 text-sm">
                      <Map className="text-green-600 flex-shrink-0 mt-0.5" size={16} />
                      <div>
                        <span className="font-medium text-gray-700">Location:</span>
                        <span className="text-gray-600 ml-2">{result.urlscan_stats!.raw_data.country} ({result.urlscan_stats!.raw_data.ip})</span>
                      </div>
                    </div>
                    <div className="flex items-start gap-2 text-sm">
                      <FileText className="text-orange-600 flex-shrink-0 mt-0.5" size={16} />
                      <div>
                        <span className="font-medium text-gray-700">Page Title:</span>
                        <span className="text-gray-600 ml-2">{result.urlscan_stats!.raw_data.page.title || 'N/A'}</span>
                      </div>
                    </div>
                  </div>

                  {/* Stats */}
                  <div className="grid grid-cols-2 gap-4 mb-6">
                    <div className="bg-red-50 rounded-xl p-3 text-center">
                      <p className="text-2xl font-bold text-red-600">
                        {result.urlscan_stats!.raw_data.stats.maliciousRequests}
                      </p>
                      <p className="text-xs text-gray-600 mt-1">Malicious Requests</p>
                    </div>
                    <div className="bg-blue-50 rounded-xl p-3 text-center">
                      <p className="text-2xl font-bold text-blue-600">
                        {result.urlscan_stats!.raw_data.stats.totalRequests}
                      </p>
                      <p className="text-xs text-gray-600 mt-1">Total Requests</p>
                    </div>
                    <div className="bg-purple-50 rounded-xl p-3 text-center">
                      <p className="text-2xl font-bold text-purple-600">
                        {result.urlscan_stats!.raw_data.stats.uniqueDomains}
                      </p>
                      <p className="text-xs text-gray-600 mt-1">Unique Domains</p>
                    </div>
                    <div className="bg-green-50 rounded-xl p-3 text-center">
                      <p className="text-2xl font-bold text-green-600">
                        {result.urlscan_stats!.raw_data.verdicts.overall.score}
                      </p>
                      <p className="text-xs text-gray-600 mt-1">Overall Score</p>
                    </div>
                  </div>

                  {/* Verdict Status */}
                  <div className={`rounded-xl p-4 ${
                    result.urlscan_stats!.raw_data.verdicts.overall.malicious 
                      ? 'bg-red-50 border border-red-200' 
                      : 'bg-green-50 border border-green-200'
                  }`}>
                    <p className="text-sm font-semibold">
                      {result.urlscan_stats!.raw_data.verdicts.overall.malicious ? (
                        <span className="text-red-700">⚠️ Flagged as Malicious</span>
                      ) : (
                        <span className="text-green-700">✓ No Malicious Activity</span>
                      )}
                    </p>
                  </div>
                </motion.div>
              )}
            </div>

            {/* ML Model Prediction Section */}
            {result.ml_prediction && (
              <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.65 }}
                className="bg-white rounded-3xl p-8 shadow-lg border border-gray-100"
              >
                <div className="flex items-center gap-3 mb-6">
                  <div className="w-12 h-12 bg-gradient-to-br from-green-600 to-teal-700 rounded-xl flex items-center justify-center">
                    <Brain className="text-white" size={24} />
                  </div>
                  <div>
                    <h3 className="text-xl font-bold text-gray-900">
                      ML Model Detection
                    </h3>
                    <p className="text-sm text-gray-600">
                      BERT-based phishing classifier
                    </p>
                  </div>
                </div>

                {/* Prediction Result */}
                <div className={`rounded-2xl p-6 mb-6 border-2 ${
                  result.ml_prediction.is_phishing
                    ? 'bg-red-50 border-red-300'
                    : 'bg-green-50 border-green-300'
                }`}>
                  <div className="flex items-center justify-between mb-4">
                    <div>
                      <p className="text-sm font-medium text-gray-600 mb-1">Classification</p>
                      <p className={`text-3xl font-bold ${
                        result.ml_prediction.is_phishing ? 'text-red-700' : 'text-green-700'
                      }`}>
                        {result.ml_prediction.is_phishing ? 'PHISHING' : 'LEGITIMATE'}
                      </p>
                    </div>
                    <div className={`w-20 h-20 rounded-full flex items-center justify-center ${
                      result.ml_prediction.is_phishing ? 'bg-red-200' : 'bg-green-200'
                    }`}>
                      {result.ml_prediction.is_phishing ? (
                        <AlertCircle className="text-red-700" size={40} />
                      ) : (
                        <CheckCircle className="text-green-700" size={40} />
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <p className="text-sm text-gray-600 mb-1">Model Confidence</p>
                      <p className="text-2xl font-bold text-gray-900">
                        {(result.ml_prediction.confidence * 100).toFixed(1)}%
                      </p>
                    </div>
                    <div>
                      <p className="text-sm text-gray-600 mb-1">Safety Score</p>
                      <p className="text-2xl font-bold text-gray-900">
                        {result.ml_prediction.safety_score}/10
                      </p>
                    </div>
                  </div>
                </div>

                {/* Probability Breakdown */}
                <div className="space-y-4">
                  <div>
                    <div className="flex justify-between items-center mb-2">
                      <span className="text-sm font-medium text-gray-700">Phishing Probability</span>
                      <span className="text-sm font-bold text-red-600">
                        {(result.ml_prediction.phishing_probability * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="w-full bg-gray-200 rounded-full h-3">
                      <div
                        className="h-3 bg-gradient-to-r from-red-500 to-red-600 rounded-full transition-all duration-500"
                        style={{ width: `${result.ml_prediction.phishing_probability * 100}%` }}
                      ></div>
                    </div>
                  </div>

                  <div>
                    <div className="flex justify-between items-center mb-2">
                      <span className="text-sm font-medium text-gray-700">Legitimate Probability</span>
                      <span className="text-sm font-bold text-green-600">
                        {(result.ml_prediction.legitimate_probability * 100).toFixed(1)}%
                      </span>
                    </div>
                    <div className="w-full bg-gray-200 rounded-full h-3">
                      <div
                        className="h-3 bg-gradient-to-r from-green-500 to-green-600 rounded-full transition-all duration-500"
                        style={{ width: `${result.ml_prediction.legitimate_probability * 100}%` }}
                      ></div>
                    </div>
                  </div>
                </div>

                <div className="mt-6 bg-blue-50 border border-blue-200 rounded-xl p-4">
                  <p className="text-sm text-blue-800">
                    <strong>ℹ️ About this model:</strong> This BERT-based classifier was trained on thousands of phishing and legitimate URLs to detect suspicious patterns in URL structure.
                  </p>
                </div>
              </motion.div>
            )}

            {/* Domain Information Section */}
            {result.domain_info && (
              <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 1.0 }}
                className="bg-white rounded-3xl p-8 shadow-lg border border-gray-100"
              >
                <div className="flex items-center gap-3 mb-6">
                  <div className="w-12 h-12 bg-gradient-to-br from-cyan-600 to-blue-700 rounded-xl flex items-center justify-center">
                    <Globe className="text-white" size={24} />
                  </div>
                  <div>
                    <h3 className="text-2xl font-bold text-gray-900">
                      Domain Intelligence
                    </h3>
                    <p className="text-sm text-gray-600">
                      WHOIS & SSL Certificate Analysis
                    </p>
                  </div>
                </div>

                {/* Trust Score */}
                <div className="mb-6 bg-gradient-to-r from-cyan-50 to-blue-50 rounded-2xl p-6 border-2 border-cyan-200">
                  <div className="flex items-center justify-between mb-4">
                    <div>
                      <p className="text-sm font-medium text-gray-600 mb-1">Domain Trust Score</p>
                      <p className="text-4xl font-bold text-cyan-700">
                        {result.domain_info.trust_score}/10
                      </p>
                    </div>
                    <div className={`w-20 h-20 rounded-full flex items-center justify-center ${
                      result.domain_info.trust_score >= 8 ? 'bg-green-200' :
                      result.domain_info.trust_score >= 5 ? 'bg-yellow-200' :
                      'bg-red-200'
                    }`}>
                      {result.domain_info.trust_score >= 8 ? (
                        <CheckCircle className="text-green-700" size={40} />
                      ) : result.domain_info.trust_score >= 5 ? (
                        <AlertTriangle className="text-yellow-700" size={40} />
                      ) : (
                        <AlertCircle className="text-red-700" size={40} />
                      )}
                    </div>
                  </div>
                  <div className="w-full bg-gray-200 rounded-full h-4">
                    <div
                      className={`h-4 rounded-full transition-all duration-500 ${
                        result.domain_info.trust_score >= 8 ? 'bg-gradient-to-r from-green-500 to-green-600' :
                        result.domain_info.trust_score >= 5 ? 'bg-gradient-to-r from-yellow-500 to-yellow-600' :
                        'bg-gradient-to-r from-red-500 to-red-600'
                      }`}
                      style={{ width: `${result.domain_info.trust_score * 10}%` }}
                    ></div>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* WHOIS Information */}
                  {result.domain_info.whois_data && (
                    <div className="space-y-4">
                      <h4 className="font-bold text-gray-900 text-lg mb-4 flex items-center gap-2">
                        <FileText size={20} className="text-cyan-600" />
                        WHOIS Information
                      </h4>

                      <div className="space-y-3">
                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Domain Age</p>
                          <p className="text-lg font-bold text-gray-900">
                            {Math.floor(result.domain_info.domain_age_days / 365)} years, {result.domain_info.domain_age_days % 365} days
                          </p>
                          <p className="text-xs text-gray-600 mt-1">
                            Registered: {new Date(result.domain_info.whois_data.created_date).toLocaleDateString()}
                          </p>
                        </div>

                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Registrar</p>
                          <p className="text-sm font-medium text-gray-900">
                            {result.domain_info.whois_data.registrar || 'N/A'}
                          </p>
                        </div>

                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Registrant</p>
                          <p className="text-sm font-medium text-gray-900">
                            {result.domain_info.whois_data.registrant || 'Private'}
                          </p>
                          {result.domain_info.whois_data.registrant_country && (
                            <p className="text-xs text-gray-600 mt-1">
                              Country: {result.domain_info.whois_data.registrant_country}
                            </p>
                          )}
                        </div>

                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Expires</p>
                          <p className="text-sm font-medium text-gray-900">
                            {new Date(result.domain_info.whois_data.expires_date).toLocaleDateString()}
                          </p>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* SSL Certificate */}
                  {result.domain_info.ssl_certificate && (
                    <div className="space-y-4">
                      <h4 className="font-bold text-gray-900 text-lg mb-4 flex items-center gap-2">
                        <Shield size={20} className="text-cyan-600" />
                        SSL Certificate
                      </h4>

                      <div className={`rounded-xl p-4 border-2 ${
                        result.domain_info.ssl_certificate.valid
                          ? 'bg-green-50 border-green-300'
                          : 'bg-red-50 border-red-300'
                      }`}>
                        <div className="flex items-center gap-2 mb-2">
                          {result.domain_info.ssl_certificate.valid ? (
                            <CheckCircle className="text-green-600" size={20} />
                          ) : (
                            <AlertCircle className="text-red-600" size={20} />
                          )}
                          <p className="font-bold text-gray-900">
                            {result.domain_info.ssl_certificate.valid ? 'Valid Certificate' : 'Invalid Certificate'}
                          </p>
                        </div>
                        {result.domain_info.ssl_certificate.is_expired && (
                          <p className="text-sm text-red-700">⚠️ Certificate has expired</p>
                        )}
                        {result.domain_info.ssl_certificate.is_self_signed && (
                          <p className="text-sm text-red-700">⚠️ Self-signed certificate</p>
                        )}
                      </div>

                      <div className="space-y-3">
                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Issued By</p>
                          <p className="text-sm font-medium text-gray-900">
                            {result.domain_info.ssl_certificate.issuer}
                          </p>
                        </div>

                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Common Name</p>
                          <p className="text-sm font-medium text-gray-900">
                            {result.domain_info.ssl_certificate.common_name}
                          </p>
                        </div>

                        <div className="bg-gray-50 rounded-xl p-4">
                          <p className="text-xs text-gray-500 mb-1">Valid Period</p>
                          <p className="text-sm font-medium text-gray-900">
                            {result.domain_info.ssl_certificate.valid_from} to {result.domain_info.ssl_certificate.valid_to}
                          </p>
                          <p className="text-xs text-gray-600 mt-1">
                            Expires in {result.domain_info.ssl_certificate.days_until_expiry} days
                          </p>
                        </div>

                        {result.domain_info.ssl_certificate.is_wildcard && (
                          <div className="bg-blue-50 rounded-xl p-3 border border-blue-200">
                            <p className="text-sm text-blue-800">
                              ℹ️ Wildcard certificate (covers multiple subdomains)
                            </p>
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                {/* Risk Indicators */}
                {result.domain_info.risk_indicators && result.domain_info.risk_indicators.length > 0 && (
                  <div className="mt-6 bg-orange-50 border-2 border-orange-200 rounded-2xl p-6">
                    <h4 className="font-bold text-orange-900 mb-3 flex items-center gap-2">
                      <AlertTriangle size={20} />
                      Risk Indicators Detected
                    </h4>
                    <ul className="space-y-2">
                      {result.domain_info.risk_indicators.map((indicator, index) => (
                        <li key={index} className="flex items-start gap-2 text-sm text-orange-800">
                          <span className="text-orange-600 mt-0.5">•</span>
                          <span>{indicator}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </motion.div>
            )}

            {/* AI Analysis Section */}
            {result.combined_analysis && (
              <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: 0.7 }}
                className="bg-gradient-to-br from-indigo-50 to-purple-50 rounded-3xl p-8 shadow-lg border-2 border-indigo-200"
              >
                <div className="flex items-center gap-3 mb-6">
                  <div className="w-12 h-12 bg-gradient-to-br from-indigo-600 to-purple-600 rounded-xl flex items-center justify-center">
                    <Brain className="text-white" size={24} />
                  </div>
                  <div>
                    <h3 className="text-2xl font-bold text-gray-900">
                      AI-Powered Comprehensive Analysis
                    </h3>
                    <p className="text-sm text-gray-600">
                      Deep analysis of all security sources with GPT-4
                    </p>
                  </div>
                </div>

                <div className="space-y-6">
                  {/* Classification Badge */}
                  <div className="flex items-center gap-4 flex-wrap">
                    <span className="text-sm font-medium text-gray-700">Final Classification:</span>
                    <span className={`px-6 py-3 rounded-full font-bold text-base ${
                      result.combined_analysis.final_verdict === 'safe' 
                        ? 'bg-green-100 text-green-700'
                        : result.combined_analysis.final_verdict === 'low-risk'
                        ? 'bg-blue-100 text-blue-700'
                        : result.combined_analysis.final_verdict === 'suspicious'
                        ? 'bg-yellow-100 text-yellow-700'
                        : 'bg-red-100 text-red-700'
                    }`}>
                      {result.combined_analysis.final_verdict.toUpperCase().replace('-', ' ')}
                    </span>
                  </div>

                  {/* Risk Score with Visual Bar */}
                  <div>
                    <div className="flex justify-between items-center mb-3">
                      <span className="text-base font-medium text-gray-700">AI Safety Assessment:</span>
                      <span className="text-4xl font-bold text-indigo-600">
                        {result.combined_analysis.safety_score}/10
                      </span>
                    </div>
                    <div className="w-full bg-gray-200 rounded-full h-5 overflow-hidden">
                      <div 
                        className={`h-full rounded-full transition-all duration-700 ${
                          result.combined_analysis.safety_score >= 9
                            ? 'bg-gradient-to-r from-green-500 to-green-600'
                            : result.combined_analysis.safety_score >= 6
                            ? 'bg-gradient-to-r from-blue-500 to-blue-600'
                            : result.combined_analysis.safety_score >= 3
                            ? 'bg-gradient-to-r from-yellow-500 to-yellow-600'
                            : 'bg-gradient-to-r from-red-500 to-red-600'
                        }`}
                        style={{ width: `${result.combined_analysis.safety_score * 10}%` }}
                      ></div>
                    </div>
                    <div className="flex justify-between text-xs text-gray-500 mt-2">
                      <span>Dangerous</span>
                      <span>Safe</span>
                    </div>
                  </div>

                  {/* Key Findings Card */}
                  <div className="bg-white/80 backdrop-blur-sm rounded-2xl p-6 border-2 border-indigo-200 shadow-sm">
                    <div className="flex items-start gap-3">
                      <Eye className="text-indigo-600 flex-shrink-0 mt-1" size={24} />
                      <div className="flex-1">
                        <h4 className="font-bold text-gray-900 mb-3 text-lg">Key Findings:</h4>
                        <p className="text-gray-700 leading-relaxed text-base">
                          {result.combined_analysis.key_findings}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Recommendation Card */}
                  <div className="bg-white/80 backdrop-blur-sm rounded-2xl p-6 border-2 border-indigo-200 shadow-sm">
                    <div className="flex items-start gap-3">
                      <Info className="text-indigo-600 flex-shrink-0 mt-1" size={24} />
                      <div className="flex-1">
                        <h4 className="font-bold text-gray-900 mb-3 text-lg">Expert Recommendation:</h4>
                        <p className="text-gray-700 leading-relaxed whitespace-pre-line text-base">
                          {result.combined_analysis.recommendation}
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              </motion.div>
            )}
          </div>
        </div>

        {/* Action Buttons */}
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.8 }}
          className="flex gap-4 justify-center pt-6"
        >
          <motion.button
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
            onClick={exportToPDF}
            disabled={exportingPDF}
            className="inline-flex items-center gap-2 bg-gradient-to-r from-blue-600 to-purple-600 text-white px-6 py-3 rounded-xl font-semibold shadow-lg hover:shadow-xl cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed transition-all"
          >
            {exportingPDF ? (
              <>
                <Loader2 className="animate-spin" size={20} />
                Generating PDF...
              </>
            ) : (
              <>
                <Download size={20} />
                Export as PDF
              </>
            )}
          </motion.button>
          <Link
            href="/dashboard"
            className="bg-white text-gray-700 py-3 px-8 rounded-2xl font-semibold border-2 border-gray-200 hover:border-gray-300 transition-all"
          >
            View Dashboard
          </Link>
        </motion.div>
      </motion.div>
    </div>
  )
}

// =============================
// Helper Function
// =============================

function extractDomain(url: string): string {
  try {
    const urlObj = new URL(url.startsWith('http') ? url : `https://${url}`)
    return urlObj.hostname.replace('www.', '')
  } catch {
    return url.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0]
  }
}