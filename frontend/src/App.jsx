import React from 'react'
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom'
import Layout from './components/Layout'
import Dashboard from './pages/Dashboard'
import FlowViewer from './pages/FlowViewer'
import TorMap from './pages/TorMap'
import AnalysisResults from './pages/AnalysisResults'
import './App.css'

function App() {
  return (
    <Router>
      <Layout>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/flows" element={<FlowViewer />} />
          <Route path="/map" element={<TorMap />} />
          <Route path="/results" element={<AnalysisResults />} />
        </Routes>
      </Layout>
    </Router>
  )
}

export default App

