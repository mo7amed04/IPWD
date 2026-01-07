'use client'

import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'
import { motion } from 'framer-motion'
import { historyAPI } from '@/lib/api'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts'
import { Shield, AlertTriangle, CheckCircle, TrendingUp, Clock, Globe, Eye } from 'lucide-react'
import Link from 'next/link'

interface Stats {
  total_scans: number
  phishing_detected: number
  safe_urls: number
  detection_rate: number
}

interface ScanHistory {
  id: number
  url: string
  is_phishing: boolean
  confidence: number
  risk_level: string
  final_verdict: string
  safety_score: number
  scan_date: string
  vt_malicious: number
  vt_total_scans: number
}

export default function DashboardPage() {
  const router = useRouter()
  const [stats, setStats] = useState<Stats | null>(null)
  const [history, setHistory] = useState<ScanHistory[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    fetchData()
  }, [])

  const fetchData = async () => {
    try {
      const [statsData, historyData] = await Promise.all([
        historyAPI.getStats(),
        historyAPI.getHistory()
      ])
      setStats(statsData)
      setHistory(historyData.history || [])
    } catch (error) {
      console.error('Failed to fetch data:', error)
    } finally {
      setLoading(false)
    }
  }

  const handleViewScan = async (scanId: number) => {
    try {
      const scanData = await historyAPI.getScanByID(scanId)
      // Store in sessionStorage for results page
      sessionStorage.setItem('scanResult', JSON.stringify(scanData))
      router.push('/results')
    } catch (error) {
      console.error('Failed to load scan details:', error)
    }
  }

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    )
  }

  // Prepare chart data
  const barChartData = [
    { name: 'Phishing', value: stats?.phishing_detected || 0, fill: '#ef4444' },
    { name: 'Safe', value: stats?.safe_urls || 0, fill: '#10b981' },
  ]

  const pieChartData = [
    { name: 'Phishing', value: stats?.phishing_detected || 0 },
    { name: 'Safe', value: stats?.safe_urls || 0 },
  ]

  const COLORS = ['#ef4444', '#10b981']

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-purple-50">
      <div className="container mx-auto px-4 py-12">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5 }}
          className="mb-12"
        >
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-4xl font-bold bg-gradient-to-r from-blue-600 to-purple-600 bg-clip-text text-transparent mb-2">
                Dashboard
              </h1>
              <p className="text-gray-600">Overview of your phishing detection activity</p>
            </div>
            <Link
              href="/scan"
              className="bg-gradient-to-r from-blue-600 to-purple-600 text-white px-6 py-3 rounded-xl font-semibold shadow-lg hover:shadow-xl transition-all flex items-center gap-2"
            >
              <Shield size={20} />
              New Scan
            </Link>
          </div>
        </motion.div>

        {/* Stats Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
            className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100"
          >
            <div className="flex items-center justify-between mb-4">
              <div className="p-3 bg-blue-100 rounded-xl">
                <Globe className="text-blue-600" size={24} />
              </div>
              <TrendingUp className="text-gray-400" size={20} />
            </div>
            <h3 className="text-gray-600 text-sm font-medium mb-1">Total Scans</h3>
            <p className="text-3xl font-bold text-gray-900">{stats?.total_scans || 0}</p>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
            className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100"
          >
            <div className="flex items-center justify-between mb-4">
              <div className="p-3 bg-red-100 rounded-xl">
                <AlertTriangle className="text-red-600" size={24} />
              </div>
              <TrendingUp className="text-gray-400" size={20} />
            </div>
            <h3 className="text-gray-600 text-sm font-medium mb-1">Phishing Detected</h3>
            <p className="text-3xl font-bold text-red-600">{stats?.phishing_detected || 0}</p>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.3 }}
            className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100"
          >
            <div className="flex items-center justify-between mb-4">
              <div className="p-3 bg-green-100 rounded-xl">
                <CheckCircle className="text-green-600" size={24} />
              </div>
              <TrendingUp className="text-gray-400" size={20} />
            </div>
            <h3 className="text-gray-600 text-sm font-medium mb-1">Safe URLs</h3>
            <p className="text-3xl font-bold text-green-600">{stats?.safe_urls || 0}</p>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.4 }}
            className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100"
          >
            <div className="flex items-center justify-between mb-4">
              <div className="p-3 bg-purple-100 rounded-xl">
                <Shield className="text-purple-600" size={24} />
              </div>
              <TrendingUp className="text-gray-400" size={20} />
            </div>
            <h3 className="text-gray-600 text-sm font-medium mb-1">Detection Rate</h3>
            <p className="text-3xl font-bold text-purple-600">
              {stats?.detection_rate?.toFixed(1) || 0}%
            </p>
          </motion.div>
        </div>

        {/* Charts Section */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
          <motion.div
            initial={{ opacity: 0, x: -20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: 0.5 }}
            className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100"
          >
            <h2 className="text-xl font-bold text-gray-900 mb-6 flex items-center gap-2">
              <div className="w-6 h-6 bg-blue-100 rounded flex items-center justify-center">
                <div className="w-4 h-4 bg-blue-600 rounded-sm"></div>
              </div>
              Scan Results Overview
            </h2>
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={barChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#f0f0f0" />
                <XAxis dataKey="name" stroke="#6b7280" />
                <YAxis stroke="#6b7280" />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: '#fff',
                    border: '1px solid #e5e7eb',
                    borderRadius: '0.5rem'
                  }}
                />
                <Bar dataKey="value" radius={[8, 8, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: 0.6 }}
            className="bg-white rounded-2xl p-6 shadow-lg border border-gray-100"
          >
            <h2 className="text-xl font-bold text-gray-900 mb-6 flex items-center gap-2">
              <div className="w-6 h-6 bg-purple-100 rounded-full flex items-center justify-center">
                <div className="w-4 h-4 bg-purple-600 rounded-full"></div>
              </div>
              Distribution
            </h2>
            <ResponsiveContainer width="100%" height={300}>
              <PieChart>
                <Pie
                  data={pieChartData}
                  cx="50%"
                  cy="50%"
                  labelLine={false}
                  label={(entry) => {
                    const percent = entry.percent || 0;
                    return `${entry.name}: ${(percent * 100).toFixed(0)}%`;
                  }}
                  outerRadius={100}
                  fill="#8884d8"
                  dataKey="value"
                >
                  {pieChartData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </motion.div>
        </div>

        {/* Recent Scans Table */}
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.7 }}
          className="bg-white rounded-2xl shadow-lg border border-gray-100 overflow-hidden"
        >
          <div className="p-6 border-b border-gray-100">
            <h2 className="text-xl font-bold text-gray-900 flex items-center gap-2">
              <Clock className="text-blue-600" size={24} />
              Recent Scans
            </h2>
          </div>
          
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    URL
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Verdict
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Risk Level
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Safety Score
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Date
                  </th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {history.length > 0 ? (
                  history.slice(0, 10).map((scan, index) => (
                    <motion.tr
                      key={scan.id}
                      initial={{ opacity: 0, x: -20 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ delay: 0.8 + (index * 0.05) }}
                      className="hover:bg-gray-50 transition-colors"
                    >
                      <td className="px-6 py-4">
                        <div className="flex items-center">
                          <Globe className="text-gray-400 mr-2 flex-shrink-0" size={16} />
                          <span className="text-sm text-gray-900 max-w-xs truncate">
                            {scan.url}
                          </span>
                        </div>
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap">
                        <span className={`px-3 py-1 text-xs font-semibold rounded-full ${
                          scan.final_verdict === 'safe' 
                            ? 'bg-green-100 text-green-800'
                            : scan.final_verdict === 'low-risk'
                            ? 'bg-blue-100 text-blue-800'
                            : scan.final_verdict === 'suspicious'
                            ? 'bg-yellow-100 text-yellow-800'
                            : 'bg-red-100 text-red-800'
                        }`}>
                          {scan.final_verdict.replace('-', ' ').toUpperCase()}
                        </span>
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap">
                        <span className={`text-sm font-medium ${
                          scan.risk_level === 'High' ? 'text-red-600' :
                          scan.risk_level === 'Medium' ? 'text-yellow-600' :
                          scan.risk_level === 'Low' ? 'text-blue-600' :
                          'text-green-600'
                        }`}>
                          {scan.risk_level}
                        </span>
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-bold text-gray-900">
                            {scan.safety_score}/10
                          </span>
                          <div className="w-16 bg-gray-200 rounded-full h-2">
                            <div 
                              className={`h-2 rounded-full ${
                                scan.safety_score >= 9 ? 'bg-green-500' :
                                scan.safety_score >= 6 ? 'bg-blue-500' :
                                scan.safety_score >= 3 ? 'bg-yellow-500' :
                                'bg-red-500'
                              }`}
                              style={{ width: `${scan.safety_score * 10}%` }}
                            ></div>
                          </div>
                        </div>
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">
                        {new Date(scan.scan_date).toLocaleDateString()}
                      </td>
                      <td className="px-6 py-4 whitespace-nowrap">
                        <button
                          onClick={() => handleViewScan(scan.id)}
                          className="inline-flex items-center gap-2 text-blue-600 hover:text-blue-700 font-medium text-sm transition-colors cursor-pointer"
                        >
                          <Eye size={16} />
                          View Details
                        </button>
                      </td>
                    </motion.tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={6} className="px-6 py-12 text-center text-gray-500">
                      <Shield className="mx-auto mb-4 text-gray-400" size={48} />
                      <p className="text-lg font-medium mb-2">No scans yet</p>
                      <p className="text-sm">Start by scanning your first URL</p>
                      <Link
                        href="/scan"
                        className="inline-block mt-4 bg-blue-600 text-white px-6 py-2 rounded-lg hover:bg-blue-700 transition-colors"
                      >
                        Scan Now
                      </Link>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {history.length > 10 && (
            <div className="p-4 bg-gray-50 border-t border-gray-200 text-center">
              <p className="text-sm text-gray-600">
                Showing 10 of {history.length} total scans
              </p>
            </div>
          )}
        </motion.div>
      </div>
    </div>
  )
}