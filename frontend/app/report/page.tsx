'use client'

import { useState } from 'react'
import { useRouter } from 'next/navigation'
import { motion, AnimatePresence } from 'framer-motion'
import { reportAPI } from '@/lib/api'
import { Shield, AlertTriangle, Globe, FileText, CheckCircle, X } from 'lucide-react'

export default function ReportPage() {
  const router = useRouter()
  const [url, setUrl] = useState('')
  const [category, setCategory] = useState('')
  const [description, setDescription] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [showConfirmation, setShowConfirmation] = useState(false)
  const [success, setSuccess] = useState(false)

  const categories = [
    { value: 'phishing', label: 'Phishing / Fake Login', icon: '🎣' },
    { value: 'malware', label: 'Malware Distribution', icon: '🦠' },
    { value: 'scam', label: 'Scam / Fraud', icon: '💰' },
    { value: 'impersonation', label: 'Brand Impersonation', icon: '🎭' },
    { value: 'spam', label: 'Spam / Unwanted Content', icon: '📧' },
    { value: 'other', label: 'Other Suspicious Activity', icon: '⚠️' },
  ]

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    
    if (!url || !category) {
      setError('Please fill in all required fields')
      return
    }

    setShowConfirmation(true)
  }

  const confirmSubmit = async () => {
    setLoading(true)
    setShowConfirmation(false)

    try {
      await reportAPI.submitReport({ url, category, description })
      setSuccess(true)
      
      // Reset form after success
      setTimeout(() => {
        router.push('/dashboard')
      }, 3000)
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to submit report')
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-purple-50">
      <div className="container mx-auto px-4 py-12">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5 }}
          className="text-center mb-12"
        >
          <div className="inline-flex items-center justify-center w-20 h-20 bg-gradient-to-br from-red-600 to-orange-600 rounded-2xl mb-6 shadow-lg">
            <AlertTriangle className="text-white" size={40} />
          </div>
          <h1 className="text-4xl font-bold bg-gradient-to-r from-red-600 to-orange-600 bg-clip-text text-transparent mb-4">
            Report Suspicious Website
          </h1>
          <p className="text-lg text-gray-600 max-w-2xl mx-auto">
            Help protect the community by reporting suspicious or malicious websites
          </p>
        </motion.div>

        <div className="max-w-3xl mx-auto">
          {/* Success Message */}
          {success && (
            <motion.div
              initial={{ opacity: 0, scale: 0.9 }}
              animate={{ opacity: 1, scale: 1 }}
              className="bg-green-50 border-2 border-green-300 rounded-3xl p-8 mb-8 text-center"
            >
              <CheckCircle className="text-green-600 mx-auto mb-4" size={64} />
              <h2 className="text-2xl font-bold text-green-900 mb-2">
                Report Submitted Successfully!
              </h2>
              <p className="text-green-700">
                Thank you for helping keep our community safe. Our team will review your report shortly.
              </p>
              <p className="text-sm text-green-600 mt-4">
                Redirecting to dashboard...
              </p>
            </motion.div>
          )}

          {/* Report Form */}
          {!success && (
            <motion.div
              initial={{ y: 20, opacity: 0 }}
              animate={{ y: 0, opacity: 1 }}
              transition={{ delay: 0.2 }}
              className="bg-white rounded-3xl shadow-2xl p-8 md:p-12 border border-gray-100"
            >
              <form onSubmit={handleSubmit} className="space-y-6">
                {/* URL Input */}
                <div>
                  <label className="block text-sm font-semibold text-gray-700 mb-3">
                    <Globe className="inline mr-2" size={16} />
                    Suspicious URL *
                  </label>
                  <input
                    type="url"
                    required
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://suspicious-website.com"
                    disabled={loading}
                    className="w-full px-4 py-4 text-lg border-2 border-gray-200 rounded-xl focus:outline-none focus:ring-4 focus:ring-red-100 focus:border-red-500 transition-all disabled:bg-gray-50"
                  />
                </div>

                {/* Category Selection */}
                <div>
                  <label className="block text-sm font-semibold text-gray-700 mb-3">
                    <Shield className="inline mr-2" size={16} />
                    Threat Category *
                  </label>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {categories.map((cat) => (
                      <button
                        key={cat.value}
                        type="button"
                        onClick={() => setCategory(cat.value)}
                        disabled={loading}
                        className={`p-4 rounded-xl border-2 transition-all text-left ${
                          category === cat.value
                            ? 'border-red-500 bg-red-50'
                            : 'border-gray-200 hover:border-gray-300'
                        } disabled:opacity-50`}
                      >
                        <span className="text-2xl mr-2">{cat.icon}</span>
                        <span className="font-medium text-gray-900">{cat.label}</span>
                      </button>
                    ))}
                  </div>
                </div>

                {/* Description */}
                <div>
                  <label className="block text-sm font-semibold text-gray-700 mb-3">
                    <FileText className="inline mr-2" size={16} />
                    Additional Details (Optional)
                  </label>
                  <textarea
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Please describe what makes this website suspicious (e.g., fake login page, requesting personal information, suspicious redirects...)"
                    rows={4}
                    disabled={loading}
                    className="w-full px-4 py-4 border-2 border-gray-200 rounded-xl focus:outline-none focus:ring-4 focus:ring-red-100 focus:border-red-500 transition-all resize-none disabled:bg-gray-50"
                  />
                </div>

                {/* Error Message */}
                {error && (
                  <motion.div
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    className="bg-red-50 border-2 border-red-200 rounded-xl p-4 flex items-start gap-3"
                  >
                    <AlertTriangle className="text-red-600 flex-shrink-0" size={20} />
                    <p className="text-red-700 text-sm">{error}</p>
                  </motion.div>
                )}

                {/* Submit Button */}
                <motion.button
                  whileHover={{ scale: loading ? 1 : 1.02 }}
                  whileTap={{ scale: loading ? 1 : 0.98 }}
                  type="submit"
                  disabled={loading}
                  className="w-full bg-gradient-to-r from-red-600 to-orange-600 text-white py-5 px-8 rounded-2xl font-semibold text-lg shadow-lg hover:shadow-xl disabled:opacity-50 disabled:cursor-not-allowed transition-all"
                >
                  {loading ? 'Submitting Report...' : 'Submit Report'}
                </motion.button>

                <p className="text-sm text-gray-500 text-center">
                  * Required fields. Your report will be reviewed by our security team.
                </p>
              </form>
            </motion.div>
          )}

          {/* Info Box */}
          <motion.div
            initial={{ y: 20, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            transition={{ delay: 0.4 }}
            className="mt-8 bg-blue-50 border border-blue-200 rounded-2xl p-6"
          >
            <h3 className="font-bold text-blue-900 mb-3 flex items-center gap-2">
              <Shield size={20} />
              How Your Report Helps
            </h3>
            <ul className="space-y-2 text-sm text-blue-800">
              <li className="flex items-start gap-2">
                <span className="text-blue-600 mt-0.5">•</span>
                <span>Your report contributes to our community-driven threat database</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-blue-600 mt-0.5">•</span>
                <span>Reported domains are flagged in future scans for all users</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-blue-600 mt-0.5">•</span>
                <span>Multiple reports trigger automatic high-priority alerts</span>
              </li>
              <li className="flex items-start gap-2">
                <span className="text-blue-600 mt-0.5">•</span>
                <span>Our AI analysis considers community reports for better accuracy</span>
              </li>
            </ul>
          </motion.div>
        </div>
      </div>

      {/* Confirmation Modal */}
      <AnimatePresence>
        {showConfirmation && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4"
            onClick={() => setShowConfirmation(false)}
          >
            <motion.div
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              exit={{ scale: 0.9, opacity: 0 }}
              onClick={(e) => e.stopPropagation()}
              className="bg-white rounded-3xl p-8 max-w-md w-full shadow-2xl"
            >
              <div className="text-center mb-6">
                <div className="inline-flex items-center justify-center w-16 h-16 bg-red-100 rounded-full mb-4">
                  <AlertTriangle className="text-red-600" size={32} />
                </div>
                <h2 className="text-2xl font-bold text-gray-900 mb-2">
                  Confirm Report Submission
                </h2>
                <p className="text-gray-600">
                  Are you sure this website is suspicious or malicious?
                </p>
              </div>

              <div className="bg-gray-50 rounded-xl p-4 mb-6">
                <p className="text-sm font-medium text-gray-700 mb-2">URL:</p>
                <p className="text-sm text-gray-900 break-all font-mono">{url}</p>
                <p className="text-sm font-medium text-gray-700 mt-3 mb-2">Category:</p>
                <p className="text-sm text-gray-900">
                  {categories.find(c => c.value === category)?.label}
                </p>
              </div>

              <div className="flex gap-3">
                <button
                  onClick={() => setShowConfirmation(false)}
                  className="flex-1 px-6 py-3 border-2 border-gray-200 rounded-xl font-semibold text-gray-700 hover:bg-gray-50 transition-all"
                >
                  Cancel
                </button>
                <button
                  onClick={confirmSubmit}
                  className="flex-1 px-6 py-3 bg-gradient-to-r from-red-600 to-orange-600 text-white rounded-xl font-semibold shadow-lg hover:shadow-xl transition-all"
                >
                  Yes, Submit Report
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}