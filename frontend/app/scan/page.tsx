'use client'

import { motion } from 'framer-motion'
import { Shield, CheckCircle, AlertTriangle } from 'lucide-react'
import Scanner from '@/app/components/Scanner'

export default function ScanPage() {
  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-purple-50">
      {/* Hero Section */}
      <motion.div 
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 0.5 }}
        className="container mx-auto px-4 py-12"
      >
        {/* Header */}
        <motion.div 
          initial={{ y: -20, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ delay: 0.2, duration: 0.5 }}
          className="text-center mb-12"
        >
          <div className="inline-flex items-center justify-center w-20 h-20 bg-gradient-to-br from-blue-600 to-purple-600 rounded-2xl mb-6 shadow-lg">
            <Shield className="text-white" size={40} />
          </div>
          <h1 className="text-5xl font-bold bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent mb-4">
            Phishing Detection Scanner
          </h1>
          <p className="text-xl text-gray-600 max-w-2xl mx-auto">
            Protect yourself from online threats. Scan any URL instantly to detect potential phishing attempts.
          </p>
        </motion.div>

        <Scanner/>

        {/* Features Section */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.6, duration: 0.5 }}
          className="max-w-4xl mx-auto mt-12"
        >
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {/* Feature 1 - Multi-Layer Detection */}
            <div className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100">
              <div className="w-12 h-12 bg-blue-100 rounded-xl flex items-center justify-center mb-4">
                <Shield className="text-blue-600" size={24} />
              </div>
              <h3 className="font-bold text-gray-900 mb-2">Multi-Layer Analysis</h3>
              <p className="text-gray-600 text-sm">
                Hybrid detection combining rule-based inspection, external API verification, and AI-powered analysis.
              </p>
            </div>

            {/* Feature 2 - Comprehensive Reports */}
            <div className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100">
              <div className="w-12 h-12 bg-purple-100 rounded-xl flex items-center justify-center mb-4">
                <AlertTriangle className="text-purple-600" size={24} />
              </div>
              <h3 className="font-bold text-gray-900 mb-2">Detailed Risk Reports</h3>
              <p className="text-gray-600 text-sm">
                Receive comprehensive analysis with confidence scores, risk levels, and actionable recommendations.
              </p>
            </div>

            {/* Feature 3 - History Tracking */}
            <div className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100">
              <div className="w-12 h-12 bg-green-100 rounded-xl flex items-center justify-center mb-4">
                <CheckCircle className="text-green-600" size={24} />
              </div>
              <h3 className="font-bold text-gray-900 mb-2">Scan History</h3>
              <p className="text-gray-600 text-sm">
                Access your analysis history and track previously scanned URLs through your personal dashboard.
              </p>
            </div>
          </div>
        </motion.div>
      </motion.div>
    </div>
  )
}