'use client'

import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { useAuthStore } from '@/lib/store'
import { Shield, User, LogOut, ChevronDown, Trash2, AlertTriangle } from 'lucide-react'
import { authAPI } from '@/lib/api'

export default function Navbar() {
  const router = useRouter()
  const { user, logout, isAuthenticated } = useAuthStore()
  const [isDropdownOpen, setIsDropdownOpen] = useState(false)
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [isDeleting, setIsDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState('')

  const handleLogout = () => {
    logout()
    setIsDropdownOpen(false)
    router.push('/login')
  }

  const handleDeleteAccount = async () => {
    setIsDeleting(true)
    setDeleteError('')

    try {
      await authAPI.deleteAccount()
      
      // Logout and clear all data
      logout()
      
      // Close modals
      setShowDeleteConfirm(false)
      setIsDropdownOpen(false)
      
      // Redirect to home page
      router.push('/')
    } catch (err: any) {
      console.error('Delete account error:', err)
      setDeleteError(err.response?.data?.error || 'Failed to delete account. Please try again.')
      setIsDeleting(false)
    }
  }

  return (
    <>
      <motion.nav 
        initial={{ y: -20, opacity: 0 }}
        animate={{ y: 0, opacity: 1 }}
        transition={{ duration: 0.3 }}
        className="fixed top-0 left-0 right-0 bg-white shadow-md z-50"
      >
        <div className="container mx-auto px-4">
          <div className="flex justify-between items-center h-16">
            <Link href="/" className="flex items-center space-x-2">
              <Shield className="text-blue-600" size={32} />
              <span className="text-xl font-bold text-black">IPWD</span>
            </Link>

            <div className="flex items-center space-x-6">
              {isAuthenticated ? (
                <>
                  <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                    <Link href="/scan" className="text-gray-700 hover:text-blue-600 transition-colors">
                      Scan
                    </Link>
                  </motion.div>
                  <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                    <Link 
                      href="/report" 
                      className="text-gray-700 hover:text-blue-600 transition-colors"
                    >
                      Report
                    </Link>
                  </motion.div>
                  <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                    <Link href="/dashboard" className="text-gray-700 hover:text-blue-600 transition-colors">
                      Dashboard
                    </Link>
                  </motion.div>
                  <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                    <Link href="/api" className="text-gray-700 hover:text-blue-600 transition-colors">
                      API
                    </Link>
                  </motion.div>

                  {/* User Dropdown */}
                  <div className="relative">
                    <motion.button
                      whileHover={{ scale: 1.05 }}
                      whileTap={{ scale: 0.95 }}
                      onClick={() => setIsDropdownOpen(!isDropdownOpen)}
                      className="flex items-center gap-2 bg-gray-100 hover:bg-gray-200 px-4 py-2 rounded-lg transition-colors"
                    >
                      <div className="w-8 h-8 bg-gradient-to-br from-blue-600 to-purple-600 rounded-full flex items-center justify-center">
                        <User className="text-white" size={18} />
                      </div>
                      <ChevronDown 
                        className={`text-gray-600 transition-transform ${isDropdownOpen ? 'rotate-180' : ''}`} 
                        size={18} 
                      />
                    </motion.button>

                    {/* Dropdown Menu */}
                    <AnimatePresence>
                      {isDropdownOpen && (
                        <>
                          {/* Backdrop */}
                          <div 
                            className="fixed inset-0 z-10"
                            onClick={() => setIsDropdownOpen(false)}
                          />
                          
                          {/* Menu */}
                          <motion.div
                            initial={{ opacity: 0, y: -10, scale: 0.95 }}
                            animate={{ opacity: 1, y: 0, scale: 1 }}
                            exit={{ opacity: 0, y: -10, scale: 0.95 }}
                            transition={{ duration: 0.2 }}
                            className="absolute right-0 mt-2 w-56 bg-white rounded-xl shadow-lg border border-gray-200 py-2 z-20"
                          >
                            {/* User Info */}
                            <div className="px-4 py-3 border-b border-gray-100">
                              <div className="flex items-center gap-3">
                                <div className="w-10 h-10 bg-gradient-to-br from-blue-600 to-purple-600 rounded-full flex items-center justify-center">
                                  <User className="text-white" size={20} />
                                </div>
                                <div>
                                  <p className="font-semibold text-gray-900">{user?.username}</p>
                                  <p className="text-xs text-gray-500">Signed in</p>
                                </div>
                              </div>
                            </div>

                            {/* Delete Account Button */}
                            <button
                              onClick={() => {
                                setShowDeleteConfirm(true)
                                setIsDropdownOpen(false)
                              }}
                              className="w-full px-4 py-3 text-left flex items-center gap-3 hover:bg-red-50 transition-colors text-red-600 border-b border-gray-100"
                            >
                              <Trash2 size={18} />
                              <span className="font-medium">Delete Account</span>
                            </button>

                            {/* Logout Button */}
                            <button
                              onClick={handleLogout}
                              className="w-full px-4 py-3 text-left flex items-center gap-3 hover:bg-gray-50 transition-colors text-gray-700"
                            >
                              <LogOut size={18} />
                              <span className="font-medium">Logout</span>
                            </button>
                          </motion.div>
                        </>
                      )}
                    </AnimatePresence>
                  </div>
                </>
              ) : (
                <>
                  <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                    <Link href="/login" className="text-gray-700 hover:text-blue-600 transition-colors">
                      Login
                    </Link>
                  </motion.div>
                  <motion.div whileHover={{ scale: 1.05 }} whileTap={{ scale: 0.95 }}>
                    <Link href="/register" 
                      className="bg-blue-600 text-white px-4 py-2 rounded hover:bg-blue-700 transition-colors">
                      Register
                    </Link>
                  </motion.div>
                </>
              )}
            </div>
          </div>
        </div>
      </motion.nav>

      {/* Delete Account Confirmation Modal */}
      <AnimatePresence>
        {showDeleteConfirm && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 bg-black/50 backdrop-blur-sm flex items-center justify-center z-50 p-4"
            onClick={() => !isDeleting && setShowDeleteConfirm(false)}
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
                  Delete Account?
                </h2>
                <p className="text-gray-600">
                  This action cannot be undone. All your data will be permanently deleted.
                </p>
              </div>

              <div className="bg-red-50 rounded-xl p-4 mb-6 border-2 border-red-200">
                <p className="text-sm font-semibold text-red-900 mb-2">
                  ⚠️ This will permanently delete:
                </p>
                <ul className="text-sm text-red-800 space-y-1">
                  <li>• Your account and profile</li>
                  <li>• All scan history and results</li>
                  <li>• All submitted reports</li>
                  <li>• All associated data</li>
                </ul>
              </div>

              {deleteError && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="bg-red-50 border-2 border-red-200 rounded-xl p-3 mb-4 flex items-start gap-2"
                >
                  <AlertTriangle className="text-red-600 flex-shrink-0 mt-0.5" size={16} />
                  <p className="text-red-700 text-sm">{deleteError}</p>
                </motion.div>
              )}

              <div className="flex gap-3">
                <button
                  onClick={() => setShowDeleteConfirm(false)}
                  disabled={isDeleting}
                  className="flex-1 px-6 py-3 border-2 border-gray-200 rounded-xl font-semibold text-gray-700 hover:bg-gray-50 transition-all disabled:opacity-50"
                >
                  Cancel
                </button>
                <button
                  onClick={handleDeleteAccount}
                  disabled={isDeleting}
                  className="flex-1 px-6 py-3 bg-gradient-to-r from-red-600 to-red-700 text-white rounded-xl font-semibold shadow-lg hover:shadow-xl transition-all disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {isDeleting ? 'Deleting...' : 'Yes, Delete Account'}
                </button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </>
  )
}