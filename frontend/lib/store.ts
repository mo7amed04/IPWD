import { create } from 'zustand'
import { persist } from 'zustand/middleware'

interface User {
  user_id: number
  username: string
  token: string
}

interface AuthStore {
  user: User | null
  setUser: (user: User) => void
  logout: () => void
  isAuthenticated: boolean
}

export const useAuthStore = create<AuthStore>()(
  persist(
    (set) => ({
      user: null,
      isAuthenticated: false,
      setUser: (user) => {
        localStorage.setItem('auth_token', user.token)
        set({ user, isAuthenticated: true })
      },
      logout: () => {
        localStorage.removeItem('auth_token')
        set({ user: null, isAuthenticated: false })
      },
    }),
    {
      name: 'auth-storage',
    }
  )
)