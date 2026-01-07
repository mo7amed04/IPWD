'use client'

import { usePathname } from 'next/navigation'
import Navbar from '@/app/components/Navbar'

export default function Template({ children }: { children: React.ReactNode }) {
  const pathname = usePathname()
  
  // Hide navbar on auth pages
  const hideNavbar = pathname === '/login' || pathname === '/register'

  return (
    <>
      {!hideNavbar && <Navbar />}
      <main className={hideNavbar ? 'min-h-screen bg-gray-50 text-black' : 'min-h-screen pt-16 bg-gray-50 text-black'}>
        {children}
      </main>
    </>
  )
}