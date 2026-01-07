'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { motion } from 'framer-motion'
import { scanAPI } from '@/lib/api'
import { Loader2, Search, AlertCircle, Globe } from 'lucide-react'

export default function Scanner() {
  const router = useRouter()
  const [url, setUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)

    try {
      const data = await scanAPI.scanURL(url)
      
      // Redirect to results page with data
      const params = new URLSearchParams({
        url: data.url,
        isPhishing: data.is_phishing.toString(),
        confidence: data.confidence.toString(),
        riskLevel: data.risk_level
      })

      // Add VirusTotal stats if available
      if (data.virustotal_stats) {
        params.append('vtStats', encodeURIComponent(JSON.stringify(data.virustotal_stats)))
      }

      // Add URLScan stats if available
      if (data.urlscan_stats) {
        params.append('urlscanStats', encodeURIComponent(JSON.stringify(data.urlscan_stats)))
      }

      // Add Combined Analysis if available
      if (data.combined_analysis) {
        params.append('combinedAnalysis', encodeURIComponent(JSON.stringify(data.combined_analysis)))
      }
      
      sessionStorage.setItem("scanResult", JSON.stringify(data))
      router.push("/results")
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to scan URL')
      setLoading(false)
    }
  }

  return (
    <div>
        {/* Main Scanner Card */}
        <motion.div
          initial={{ y: 20, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ delay: 0.4, duration: 0.5 }}
          className="max-w-4xl mx-auto"
        >
          <div className="bg-white rounded-3xl shadow-2xl p-8 md:p-12 border border-gray-100">
            <form onSubmit={handleScan} className="space-y-6">
              {/* URL Input */}
              <div className="relative">
                <label className="block text-sm font-semibold text-gray-700 mb-3">
                  Enter URL to Scan
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none">
                    <Globe className="text-gray-400" size={24} />
                  </div>
                  <input
                    type="url"
                    required
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://example.com"
                    className="w-full pl-14 pr-4 py-5 text-lg border-2 border-gray-200 rounded-2xl focus:outline-none focus:ring-4 focus:ring-blue-100 focus:border-blue-500 transition-all"
                  />
                </div>
              </div>

              {/* Scan Button */}
              <motion.button
                whileHover={{ scale: loading ? 1 : 1.02 }}
                whileTap={{ scale: loading ? 1 : 0.98 }}
                type="submit"
                disabled={loading}
                className="w-full bg-gradient-to-r from-blue-600 to-purple-600 text-white py-5 px-8 rounded-2xl font-semibold text-lg shadow-lg hover:shadow-xl disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-3"
              >
                {loading ? (
                  <>
                    <Loader2 className="animate-spin" size={24} />
                    <span>Please wait, Analyzing URL...</span>
                  </>
                ) : (
                  <>
                    <Search size={24} />
                    <span>Scan URL for Threats</span>
                  </>
                )}
              </motion.button>

              {/* Error Display */}
              {error && (
                <motion.div
                  initial={{ opacity: 0, scale: 0.95 }}
                  animate={{ opacity: 1, scale: 1 }}
                  className="bg-red-50 border-2 border-red-200 rounded-2xl p-6 flex items-start gap-4"
                >
                  <AlertCircle className="text-red-600 flex-shrink-0" size={24} />
                  <div>
                    <h3 className="font-semibold text-red-900 mb-1">Error</h3>
                    <p className="text-red-700">{error}</p>
                  </div>
                </motion.div>
              )}
            </form>
          </div>
        </motion.div>
    </div>
  )
}