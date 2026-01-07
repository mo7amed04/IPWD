'use client'

import { useState } from 'react'
import { motion } from 'framer-motion'
import { publicAPI } from '@/lib/api'
import { 
  Shield, 
  Code, 
  Copy, 
  CheckCircle2, 
  Terminal, 
  Zap, 
  Globe,
  AlertCircle,
  Loader2
} from 'lucide-react'

export default function APIDocumentation() {
  const [copiedCode, setCopiedCode] = useState<string | null>(null)
  const [selectedLanguage, setSelectedLanguage] = useState('curl')
  const [testUrl, setTestUrl] = useState('')
  const [testLoading, setTestLoading] = useState(false)
  const [testResult, setTestResult] = useState<any>(null)
  const [testError, setTestError] = useState('')

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text)
    setCopiedCode(id)
    setTimeout(() => setCopiedCode(null), 2000)
  }

  const handleTestAPI = async (e: React.FormEvent) => {
    e.preventDefault()
    setTestError('')
    setTestResult(null)
    setTestLoading(true)

    try {
      const result = await publicAPI.checkURL(testUrl)
      setTestResult(result)
    } catch (err: any) {
      setTestError(err.response?.data?.error || 'Failed to check URL')
    } finally {
      setTestLoading(false)
    }
  }

  const codeExamples: Record<string, string> = {
    curl: `curl -X POST http://localhost:8080/api/public/check \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://example.com"}'`,
    
    javascript: `const response = await fetch('http://localhost:8080/api/public/check', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ url: 'https://example.com' })
});

const data = await response.json();
console.log('Is Phishing:', data.is_phishing);`,
    
    python: `import requests

response = requests.post(
    'http://localhost:8080/api/public/check',
    json={'url': 'https://example.com'}
)

data = response.json()
print(f"Is Phishing: {data['is_phishing']}")`,
    
    go: `package main

import (
    "bytes"
    "encoding/json"
    "net/http"
)

func checkURL(url string) (bool, error) {
    body, _ := json.Marshal(map[string]string{"url": url})
    
    resp, err := http.Post(
        "http://localhost:8080/api/public/check",
        "application/json",
        bytes.NewBuffer(body),
    )
    if err != nil {
        return false, err
    }
    defer resp.Body.Close()
    
    var result map[string]interface{}
    json.NewDecoder(resp.Body).Decode(&result)
    return result["is_phishing"].(bool), nil
}`
  }

  const languages = [
    { id: 'curl', name: 'cURL', icon: Terminal },
    { id: 'javascript', name: 'JavaScript', icon: Code },
    { id: 'python', name: 'Python', icon: Code },
    { id: 'go', name: 'Go', icon: Code }
  ]

  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-50 via-blue-50 to-indigo-50">
      {/* Hero Section */}
      <motion.div
        initial={{ y: 20, opacity: 0 }}
        animate={{ y: 0, opacity: 1 }}
        transition={{ duration: 0.5 }}
        className="pt-24 pb-16"
      >
        <div className="container mx-auto px-4">
          <div className="max-w-4xl mx-auto text-center">
            <motion.div
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: 0.2, duration: 0.5 }}
              className="inline-flex items-center gap-2 px-4 py-2 bg-blue-100 text-blue-700 rounded-full text-sm font-semibold mb-6"
            >
              <Zap className="w-4 h-4" />
              <span>Public API Access</span>
            </motion.div>
            
            <h1 className="text-5xl font-bold text-gray-900 mb-4">
              IPWD Public API
            </h1>
            
            <p className="text-xl text-gray-600 mb-8">
              Integrate phishing detection into your applications with a single API call. 
              No authentication required.
            </p>

            <div className="flex items-center justify-center gap-4 flex-wrap">
              <div className="flex items-center gap-2 px-4 py-2 bg-white rounded-xl shadow-md">
                <Shield className="w-5 h-5 text-green-500" />
                <span className="text-sm font-semibold text-gray-700">No API Key</span>
              </div>
              <div className="flex items-center gap-2 px-4 py-2 bg-white rounded-xl shadow-md">
                <Zap className="w-5 h-5 text-yellow-500" />
                <span className="text-sm font-semibold text-gray-700">~40s Response</span>
              </div>
              <div className="flex items-center gap-2 px-4 py-2 bg-white rounded-xl shadow-md">
                <CheckCircle2 className="w-5 h-5 text-blue-500" />
                <span className="text-sm font-semibold text-gray-700">Free Access</span>
              </div>
            </div>
          </div>
        </div>
      </motion.div>

      {/* Quick Start */}
      <div className="container mx-auto px-4 py-12">
        <motion.div
          initial={{ y: 20, opacity: 0 }}
          animate={{ y: 0, opacity: 1 }}
          transition={{ delay: 0.3, duration: 0.5 }}
          className="max-w-5xl mx-auto"
        >
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-12">
            <div className="flex items-center gap-3 mb-6">
              <div className="p-3 bg-blue-600 rounded-xl">
                <Zap className="w-6 h-6 text-white" />
              </div>
              <div>
                <h2 className="text-2xl font-bold text-gray-900">Quick Start</h2>
                <p className="text-gray-600">Get started in seconds</p>
              </div>
            </div>

            <div className="grid md:grid-cols-2 gap-6 mb-8">
              <div>
                <h3 className="text-lg font-semibold text-gray-900 mb-3">Endpoint</h3>
                <div className="bg-gray-50 rounded-xl p-4 border-2 border-blue-200">
                  <code className="text-blue-600 font-mono text-sm">
                    POST /api/public/check
                  </code>
                </div>
              </div>

              <div>
                <h3 className="text-lg font-semibold text-gray-900 mb-3">Authentication</h3>
                <div className="bg-gray-50 rounded-xl p-4 border-2 border-green-200">
                  <span className="flex items-center gap-2 text-green-600 font-semibold">
                    <CheckCircle2 className="w-5 h-5" />
                    No Authentication Required
                  </span>
                </div>
              </div>
            </div>

            {/* Request/Response Example */}
            <div className="grid md:grid-cols-2 gap-6">
              <div>
                <h3 className="text-lg font-semibold text-gray-900 mb-3">Request</h3>
                <div className="bg-gray-900 rounded-xl p-4">
                  <pre className="text-gray-100 text-sm overflow-x-auto">
                    <code>{`{
  "url": "https://example.com"
}`}</code>
                  </pre>
                </div>
              </div>

              <div>
                <h3 className="text-lg font-semibold text-gray-900 mb-3">Response</h3>
                <div className="bg-gray-900 rounded-xl p-4">
                  <pre className="text-gray-100 text-sm overflow-x-auto">
                    <code>{`{
  "url": "https://example.com",
  "is_phishing": false
}`}</code>
                  </pre>
                </div>
              </div>
            </div>
          </div>

          {/* Code Examples */}
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-12">
            <h2 className="text-2xl font-bold text-gray-900 mb-6">Code Examples</h2>
            
            {/* Language Tabs */}
            <div className="flex gap-2 mb-6 flex-wrap">
              {languages.map((lang) => (
                <motion.button
                  key={lang.id}
                  whileHover={{ scale: 1.05 }}
                  whileTap={{ scale: 0.95 }}
                  onClick={() => setSelectedLanguage(lang.id)}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-all ${
                    selectedLanguage === lang.id
                      ? 'bg-blue-600 text-white shadow-lg'
                      : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
                  }`}
                >
                  <lang.icon className="w-4 h-4" />
                  {lang.name}
                </motion.button>
              ))}
            </div>

            {/* Code Block */}
            <div className="relative bg-gray-900 rounded-xl p-6">
              <button
                onClick={() => copyToClipboard(codeExamples[selectedLanguage], selectedLanguage)}
                className="absolute top-4 right-4 p-2 bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors"
              >
                {copiedCode === selectedLanguage ? (
                  <CheckCircle2 className="w-5 h-5 text-green-400" />
                ) : (
                  <Copy className="w-5 h-5 text-gray-400" />
                )}
              </button>
              <pre className="text-gray-100 text-sm overflow-x-auto pr-12">
                <code>{codeExamples[selectedLanguage]}</code>
              </pre>
            </div>
          </div>

          {/* Live Testing */}
          <motion.div
            initial={{ y: 20, opacity: 0 }}
            animate={{ y: 0, opacity: 1 }}
            transition={{ delay: 0.5, duration: 0.5 }}
            className="bg-gradient-to-br from-blue-600 to-purple-600 rounded-2xl shadow-xl p-8 mb-12 text-white"
          >
            <div className="flex items-center gap-3 mb-6">
              <Globe className="w-8 h-8" />
              <div>
                <h2 className="text-2xl font-bold">Try It Live</h2>
                <p className="text-blue-100">Test the API directly from your browser</p>
              </div>
            </div>

            <form onSubmit={handleTestAPI} className="space-y-4">
              <div className="relative">
                <input
                  type="url"
                  required
                  value={testUrl}
                  onChange={(e) => setTestUrl(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full pl-14 pr-4 py-5 text-lg border-2 border-gray-200 rounded-2xl focus:outline-none focus:ring-4 focus:ring-blue-100 focus:border-blue-500 transition-all"
                />
              </div>

              <motion.button
                whileHover={{ scale: 1.02 }}
                whileTap={{ scale: 0.98 }}
                type="submit"
                disabled={testLoading}
                className="w-full bg-white text-blue-600 py-4 px-6 rounded-xl font-semibold text-lg shadow-lg hover:shadow-xl disabled:opacity-50 disabled:cursor-not-allowed transition-all flex items-center justify-center gap-3"
              >
                {testLoading ? (
                  <>
                    <Loader2 className="animate-spin" size={24} />
                    <span>Checking URL...</span>
                  </>
                ) : (
                  <>
                    <Shield size={24} />
                    <span>Check URL</span>
                  </>
                )}
              </motion.button>
            </form>

            {/* Test Result */}
            {testResult && (
              <motion.div
                initial={{ scale: 0.9, opacity: 0 }}
                animate={{ scale: 1, opacity: 1 }}
                className="mt-6 bg-white/10 backdrop-blur rounded-xl p-6 border border-white/20"
              >
                <h3 className="text-lg font-semibold mb-4">Result:</h3>
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-blue-100">URL:</span>
                    <span className="font-mono text-sm">{testResult.url}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-blue-100">Is Phishing:</span>
                    <span className={`font-bold text-lg ${
                      testResult.is_phishing ? 'text-red-300' : 'text-green-300'
                    }`}>
                      {testResult.is_phishing ? '⚠️ TRUE' : '✅ FALSE'}
                    </span>
                  </div>
                </div>
              </motion.div>
            )}

            {/* Test Error */}
            {testError && (
              <motion.div
                initial={{ scale: 0.9, opacity: 0 }}
                animate={{ scale: 1, opacity: 1 }}
                className="mt-6 bg-red-500/20 backdrop-blur rounded-xl p-4 border border-red-300/30 flex items-start gap-3"
              >
                <AlertCircle className="w-5 h-5 text-red-300 flex-shrink-0 mt-0.5" />
                <p className="text-red-100">{testError}</p>
              </motion.div>
            )}
          </motion.div>

          {/* Response Fields */}
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-12">
            <h2 className="text-2xl font-bold text-gray-900 mb-6">Response Fields</h2>
            
            <div className="space-y-4">
              <div className="p-4 bg-gray-50 rounded-lg border border-gray-200">
                <div className="flex items-start justify-between mb-2">
                  <code className="text-blue-600 font-mono font-semibold">url</code>
                  <span className="text-xs px-2 py-1 bg-gray-200 rounded text-gray-700">
                    string
                  </span>
                </div>
                <p className="text-sm text-gray-600">The URL that was checked</p>
              </div>

              <div className="p-4 bg-gray-50 rounded-lg border border-gray-200">
                <div className="flex items-start justify-between mb-2">
                  <code className="text-blue-600 font-mono font-semibold">is_phishing</code>
                  <span className="text-xs px-2 py-1 bg-gray-200 rounded text-gray-700">
                    boolean
                  </span>
                </div>
                <p className="text-sm text-gray-600">
                  <code className="text-green-600">true</code> if the URL is identified as phishing, 
                  <code className="text-red-600 ml-1">false</code> if safe
                </p>
              </div>
            </div>
          </div>

          {/* Error Handling */}
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-12">
            <h2 className="text-2xl font-bold text-gray-900 mb-6">Error Handling</h2>
            
            <div className="space-y-4">
              {[
                {
                  code: '400',
                  name: 'Bad Request',
                  desc: 'Invalid URL format or missing required fields',
                  example: '{"error": "Invalid URL format. URL must start with http:// or https://"}'
                },
                {
                  code: '500',
                  name: 'Internal Server Error',
                  desc: 'Unexpected server error during analysis',
                  example: '{"error": "Analysis failed. Please try again later."}'
                }
              ].map((error) => (
                <div key={error.code} className="p-4 bg-red-50 rounded-xl border-2 border-red-200">
                  <div className="flex items-start gap-4">
                    <span className="px-3 py-1 bg-red-600 text-white font-bold rounded-lg text-sm flex-shrink-0">
                      {error.code}
                    </span>
                    <div className="flex-1">
                      <h4 className="font-bold text-gray-900 mb-1">{error.name}</h4>
                      <p className="text-sm text-gray-700 mb-2">{error.desc}</p>
                      <code className="text-xs bg-red-100 px-2 py-1 rounded text-red-800 block overflow-x-auto">
                        {error.example}
                      </code>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Best Practices */}
          <div className="bg-white rounded-2xl shadow-xl p-8 mb-12">
            <h2 className="text-2xl font-bold text-gray-900 mb-6">Best Practices</h2>
            
            <div className="space-y-3">
              {[
                'Always validate URLs on the client-side before sending requests',
                'Implement proper error handling in your application',
                'Set appropriate timeout values (minimum 30 seconds)',
                'Cache results for frequently checked URLs to improve performance',
                'Display clear feedback to users during the ~25 second scan time'
              ].map((practice, index) => (
                <div key={index} className="flex items-start gap-3">
                  <CheckCircle2 className="w-5 h-5 text-green-500 flex-shrink-0 mt-0.5" />
                  <p className="text-gray-700">{practice}</p>
                </div>
              ))}
            </div>
          </div>
        </motion.div>
      </div>
    </div>
  )
}