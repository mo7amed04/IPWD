import axios from 'axios'

const API_BASE_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8080/api'

// Create axios instance
const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
})

// Add auth token to requests
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('auth_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Auth API
export const authAPI = {
  register: async (data: { username: string; email: string; password: string }) => {
    const response = await api.post('/auth/register', data)
    return response.data
  },
  
  login: async (data: { email: string; password: string }) => {
    const response = await api.post('/auth/login', data)
    return response.data
  },

  deleteAccount: async () => {
    const response = await api.delete('/auth/delete')
    return response.data
  },
}

// Scan API
export const scanAPI = {
  scanURL: async (url: string) => {
    const response = await api.post('/scan', { url })
    return response.data
  },
}

// History API
export const historyAPI = {
  getHistory: async () => {
    const response = await api.get('/history')
    return response.data
  },
  
  getScanByID: async (id: number) => {
    const response = await api.get(`/history/${id}`)
    return response.data
  },
  
  getStats: async () => {
    const response = await api.get('/stats')
    return response.data
  },
}

// Report API
export const reportAPI = {
  submitReport: async (data: { url: string; category: string; description: string }) => {
    const response = await api.post('/reports', data)
    return response.data
  },
}

// Public API
export const publicAPI = {
  checkURL: async (url: string): Promise<{ url: string; is_phishing: boolean }> => {
    // Use direct axios call without auth interceptor
    const response = await axios.post(
      `${API_BASE_URL.replace('/api', '')}/api/public/check`, 
      { url },
      {
        headers: { 'Content-Type': 'application/json' },
        timeout: 35000, // 35 seconds for scan
      }
    )
    return response.data
  },
}

export default api