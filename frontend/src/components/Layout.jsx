import React, { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import './Layout.css'

function Layout({ children }) {
  const location = useLocation()
  const [overlay, setOverlay] = useState(null)
  const [theme, setTheme] = useState(() => {
    const saved = localStorage.getItem('theme')
    return saved || 'light'
  })
  useEffect(() => {
    const ws = new WebSocket('ws://localhost:8000/api/v1/ws')
    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data)
        if (data.type === 'stats') {
          if (data.refresh_status === 'running' && data.refresh_progress && data.refresh_mode === 'manual') {
            setOverlay({
              message: 'Refreshing Tor network data…',
              percent: data.refresh_progress.percent || 0,
              phase: data.refresh_progress.phase || 'fetch'
            })
          } else {
            setOverlay(null)
          }
        }
      } catch (e) {}
    }
    ws.onerror = () => {}
    return () => ws.close()
  }, [])
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    localStorage.setItem('theme', theme)
  }, [theme])
  
  return (
    <div className="layout">
      <nav className="navbar">
        <div className="nav-container">
          <div className="nav-brand">
            <h1>Tor Analysis System</h1>
          </div>
          <ul className="nav-menu">
            <li>
              <Link to="/" className={location.pathname === '/' ? 'active' : ''}>
                Dashboard
              </Link>
            </li>
            <li>
              <Link to="/flows" className={location.pathname === '/flows' ? 'active' : ''}>
                Flow Viewer
              </Link>
            </li>
            <li>
              <Link to="/map" className={location.pathname === '/map' ? 'active' : ''}>
                Tor Network Map
              </Link>
            </li>
            <li>
              <Link to="/results" className={location.pathname === '/results' ? 'active' : ''}>
                Analysis Results
              </Link>
            </li>
            <li>
              <button
                className="theme-toggle"
                onClick={() => setTheme(t => (t === 'light' ? 'dark' : 'light'))}
                title="Toggle theme"
              >
                {theme === 'dark' ? '☀️ Light' : '🌙 Dark'}
              </button>
            </li>
          </ul>
        </div>
      </nav>
      <main className="main-content">
        {children}
      </main>
      {overlay && (
        <div className="global-overlay">
          <div className="overlay-card">
            <div className="spinner" />
            <div>
              <div style={{ fontWeight: 600 }}> {overlay.message} </div>
              <div style={{ fontSize: '0.9em', color: '#555' }}>
                Phase: {overlay.phase} • {overlay.percent}%
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

export default Layout

