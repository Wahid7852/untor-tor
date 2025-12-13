import React, { Suspense, lazy } from 'react'
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom'
import Layout from './components/Layout'
const Dashboard = lazy(() => import('./pages/Dashboard'))
const FlowViewer = lazy(() => import('./pages/FlowViewer'))
const TorMap = lazy(() => import('./pages/TorMap'))
const AnalysisResults = lazy(() => import('./pages/AnalysisResults'))
import './App.css'

function App() {
  return (
    <Router>
      <Layout>
        <Suspense fallback={
          <div className="loading">
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
              <div className="spinner" style={{ width: 22, height: 22, borderWidth: 3 }} />
              Loading…
            </div>
          </div>
        }>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/flows" element={<FlowViewer />} />
            <Route path="/map" element={<TorMap />} />
            <Route path="/results" element={<AnalysisResults />} />
          </Routes>
        </Suspense>
      </Layout>
    </Router>
  )
}

export default App

