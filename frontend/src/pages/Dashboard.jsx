import React, { useState, useEffect, useMemo, useRef } from 'react'
import axios from 'axios'
import RefreshProgressModal from '../components/RefreshProgressModal'
import './Dashboard.css'
import { useNavigate } from 'react-router-dom'

const API_BASE = '/api/v1'

function Dashboard() {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [uploading, setUploading] = useState(false)
  const [uploadResult, setUploadResult] = useState(null)
  const [capturing, setCapturing] = useState(false)
  const [captureStatus, setCaptureStatus] = useState(null)
  const [interfaces, setInterfaces] = useState([])
  const [selectedInterface, setSelectedInterface] = useState(null)
  const [savedPcap, setSavedPcap] = useState(null)
  const [torStatus, setTorStatus] = useState(null)
  const [refreshProgress, setRefreshProgress] = useState({ isOpen: false, progress: 0, phase: 'initializing', message: '' })
  const navigate = useNavigate()
  const [chartsReady, setChartsReady] = useState(false)
  const statsEtagsRef = useRef(new Map())
  const [Recharts, setRecharts] = useState(null)
  const [systemStatus, setSystemStatus] = useState(null)

  useEffect(() => {
    fetchStats()
    fetchInterfaces()
    checkCaptureStatus()
    fetchTorStatus()
    const chartTimer = setTimeout(() => setChartsReady(true), 300)

    // Poll capture status if capturing
    const statusInterval = setInterval(() => {
      if (capturing) {
        checkCaptureStatus()
      }
    }, 2000)

    return () => {
      clearInterval(statusInterval)
      clearTimeout(chartTimer)
    }
  }, [capturing])
  
  useEffect(() => {
    if (chartsReady && !Recharts) {
      import('recharts').then(mod => setRecharts(mod)).catch(() => {})
    }
  }, [chartsReady, Recharts])
  
  const fetchSystemStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE}/system/status`, { validateStatus: s => (s >= 200 && s < 300) || s === 304 })
      if (response.status !== 304) {
        setSystemStatus(response.data)
      }
    } catch (e) {}
  }
  
  useEffect(() => {
    fetchSystemStatus()
    const interval = setInterval(fetchSystemStatus, 3000)
    return () => clearInterval(interval)
  }, [])
  
  const fetchInterfaces = async () => {
    try {
      const response = await axios.get(`${API_BASE}/network-interfaces`)
      const list = response.data.interfaces || []
      setInterfaces(list)
      setSelectedInterface('')
      // Also get Tor status from this endpoint
      if (response.data.tor_running !== undefined) {
        setTorStatus({
          running: response.data.tor_running,
          message: response.data.tor_message,
          browser_running: response.data.tor_browser_running,
          socks_port: response.data.tor_socks_port,
          tor_installed: response.data.tor_installed,
          install_message: response.data.install_message,
          recommendation: response.data.recommendation
        })
      }
    } catch (error) {
      console.error('Error fetching interfaces:', error)
    }
  }
  
  const fetchTorStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE}/tor-status`)
      setTorStatus({
        running: response.data.tor_running,
        message: response.data.tor_message,
        browser_running: response.data.tor_browser_running,
        socks_port: response.data.tor_socks_port,
        tor_installed: response.data.tor_installed,
        install_message: response.data.install_message,
        recommendation: response.data.recommendation
      })
    } catch (error) {
      console.error('Error fetching Tor status:', error)
    }
  }
  
  const generateTestTraffic = async () => {
    try {
      const response = await axios.post(`${API_BASE}/generate-tor-traffic`)
      if (response.data.success) {
        alert('Success! Tor traffic generated. ' + response.data.message)
      } else {
        alert('Failed to generate traffic: ' + response.data.message)
      }
      fetchTorStatus()
    } catch (error) {
      alert('Error: ' + (error.response?.data?.detail || error.message))
    }
  }
  
  const checkCaptureStatus = async () => {
    try {
      const response = await axios.get(`${API_BASE}/live-capture-status`)
      setCaptureStatus(response.data)
      setCapturing(response.data.capturing || false)
      
      // If capture just finished, process the PCAP
      if (!response.data.capturing && response.data.output_path && captureStatus?.capturing) {
        // Capture just finished - file is saved, user can upload manually
      }
    } catch (error) {
      console.error('Error checking capture status:', error)
    }
  }
  
  // processCapturedPcap removed - no longer auto-processing captures
  
  const startLiveCapture = async (duration = 60) => {
    try {
      setCapturing(true)
      setUploadResult(null)
      setSavedPcap(null)
      
      const response = await axios.post(`${API_BASE}/start-live-capture`, {
        duration: duration,
        interface: selectedInterface
      })
      
      if (response.data.success) {
        setUploadResult({
          success: true,
          message: response.data.message || `Started capturing Tor traffic for ${duration} seconds...`
        })
      } else {
        setUploadResult({
          success: false,
          message: response.data.message || 'Failed to start capture.'
        })
      }
      
      // The backend handles stopping after duration, so we just poll for status
      // The checkCaptureStatus useEffect will handle updates
      
    } catch (error) {
      setCapturing(false)
      setUploadResult({
        success: false,
        message: error.response?.data?.detail || 'Error starting capture: ' + error.message
      })
    }
  }

  const stopLiveCapture = async () => {
    try {
      const response = await axios.post(`${API_BASE}/stop-live-capture`)
      setCapturing(false)
      
      if (response.data.success) {
        setUploadResult({
          success: true,
          message: response.data.message || 'Capture stopped!'
        })
        if (response.data.pcap_path) {
          setSavedPcap({
            path: response.data.pcap_path,
            filename: response.data.pcap_filename
          })
        }
      } else {
        setUploadResult({
          success: false,
          message: response.data.message || 'Failed to stop capture.'
        })
        setSavedPcap(null)
      }
    } catch (error) {
      setCapturing(false)
      setUploadResult({
        success: false,
        message: 'Error stopping capture: ' + (error.response?.data?.detail || error.message)
      })
      setSavedPcap(null)
    }
  }
  

  const fetchStats = async () => {
    try {
      const snapEt = statsEtagsRef.current.get('snapshot') || {}
      const snapshotRes = await axios.get(`${API_BASE}/initial-snapshot`, { headers: snapEt.etag ? { 'If-None-Match': snapEt.etag } : undefined, validateStatus: s => (s >= 200 && s < 300) || s === 304 })
      if (snapshotRes.status !== 304) {
        const s = snapshotRes.data || {}
        setStats({
          total_flows: s.flows_total ?? 0,
          tor_flows: s.tor_total ?? 0,
          analysis_results: s.results_total ?? 0,
          top_guards: Array.isArray(s.guards) ? s.guards.length : 0
        })
        statsEtagsRef.current.set('snapshot', { etag: snapshotRes.headers?.etag })
      }
      const hFlows = statsEtagsRef.current.get('flows') || {}
      const hResults = statsEtagsRef.current.get('results') || {}
      const hGuards = statsEtagsRef.current.get('guards') || {}
      const [flowsRes, resultsRes, guardsRes] = await Promise.all([
        axios.get(`${API_BASE}/flows?limit=1`, { headers: hFlows.etag ? { 'If-None-Match': hFlows.etag, 'If-Modified-Since': hFlows.lastModified || '' } : undefined, validateStatus: s => (s >= 200 && s < 300) || s === 304 }),
        axios.get(`${API_BASE}/analysis-results?limit=1`, { headers: hResults.etag ? { 'If-None-Match': hResults.etag, 'If-Modified-Since': hResults.lastModified || '' } : undefined, validateStatus: s => (s >= 200 && s < 300) || s === 304 }),
        axios.get(`${API_BASE}/guard-estimates?limit=5`, { headers: hGuards.etag ? { 'If-None-Match': hGuards.etag, 'If-Modified-Since': hGuards.lastModified || '' } : undefined, validateStatus: s => (s >= 200 && s < 300) || s === 304 })
      ])

      const newStats = {
        total_flows: flowsRes.status === 304 ? (stats?.total_flows || 0) : (flowsRes.data.count ?? flowsRes.data.total ?? 0),
        tor_flows: flowsRes.status === 304 ? (stats?.tor_flows || 0) : (flowsRes.data.tor_count ?? (flowsRes.data.flows.filter(f => f.is_tor).length)),
        analysis_results: resultsRes.status === 304 ? (stats?.analysis_results || 0) : (resultsRes.data.total || 0),
        top_guards: guardsRes.status === 304 ? (stats?.top_guards || 0) : (guardsRes.data.guards.length || 0)
      }
      setStats(newStats)
      statsEtagsRef.current.set('flows', { etag: flowsRes.headers?.etag, lastModified: flowsRes.headers?.['last-modified'] })
      statsEtagsRef.current.set('results', { etag: resultsRes.headers?.etag, lastModified: resultsRes.headers?.['last-modified'] })
      statsEtagsRef.current.set('guards', { etag: guardsRes.headers?.etag, lastModified: guardsRes.headers?.['last-modified'] })
    } catch (error) {
      console.error('Error fetching stats:', error)
    } finally {
      setLoading(false)
    }
  }

  const handleFileUpload = async (e) => {
    const file = e.target.files[0]
    if (!file) return

    // Check file size before upload (client-side check)
    const maxSize = 1024 * 1024 * 1024 // 1GB
    if (file.size > maxSize) {
      const fileSizeMB = (file.size / (1024 * 1024)).toFixed(2)
      const maxSizeMB = (maxSize / (1024 * 1024)).toFixed(2)
      setUploadResult({
        success: false,
        message: `File too large: ${fileSizeMB}MB exceeds maximum of ${maxSizeMB}MB`
      })
      return
    }

    setUploading(true)
    setUploadResult(null)
    try {
      setSystemStatus(prev => ({
        ...(prev || {}),
        pcap: {
          status: 'processing',
          filename: file.name,
          started_at: new Date().toISOString()
        }
      }))
    } catch {}

    const formData = new FormData()
    formData.append('file', file)

    try {
      const response = await axios.post(`${API_BASE}/upload-pcap`, formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
        maxContentLength: Infinity,
        maxBodyLength: Infinity,
        onUploadProgress: (progressEvent) => {
          if (progressEvent.total) {
            const percentCompleted = Math.round((progressEvent.loaded * 100) / progressEvent.total)
            setUploadResult({
              success: true,
              message: `Uploading... ${percentCompleted}%`
            })
          }
        }
      }, { params: { async_process: true } })

      setUploadResult({
        success: true,
        message: response.data.accepted ? `Upload accepted. Processing...` : `Uploaded successfully! Extracted ${response.data.flows_extracted} flows, detected ${response.data.tor_flows_detected} Tor flows.`
      })
      try {
        setSystemStatus(prev => ({
          ...(prev || {}),
          pcap: {
            status: response.data.accepted ? 'processing' : 'done',
            file_id: response.data.file_id,
            flows_extracted: response.data.flows_extracted,
            tor_flows_detected: response.data.tor_flows_detected,
            finished_at: response.data.accepted ? undefined : new Date().toISOString()
          }
        }))
      } catch {}

      fetchStats()
    } catch (error) {
      setUploadResult({
        success: false,
        message: error.response?.data?.detail || 'Upload failed'
      })
      try {
        setSystemStatus(prev => ({
          ...(prev || {}),
          pcap: {
            status: 'error',
            message: error.response?.data?.detail || error.message || 'Upload failed',
            finished_at: new Date().toISOString()
          }
        }))
      } catch {}
    } finally {
      setUploading(false)
      try {
        fetchSystemStatus()
      } catch {}
    }
  }

  const chartData = useMemo(() => ([
    { name: 'Total Flows', value: stats?.total_flows || 0 },
    { name: 'Tor Flows', value: stats?.tor_flows || 0 },
    { name: 'Analysis Results', value: stats?.analysis_results || 0 }
  ]), [stats])
 
  if (loading) {
    return (
      <div className="loading">
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
          <div className="spinner" style={{ width: 22, height: 22, borderWidth: 3 }} />
          Loading dashboard...
        </div>
      </div>
    )
  }

  return (
    <div className="dashboard">
      <div className="container">
        <div className="dashboard-header">
          <h1>Dashboard</h1>
          <img
            className="dashboard-badge"
            src="/tn-police-badge.png"
            alt="Tamil Nadu Police"
            loading="lazy"
          />
        </div>

        <div className="card">
          <h2>Upload PCAP File</h2>
          <div className="upload-section">
            <input
              type="file"
              accept=".pcap,.pcapng"
              onChange={handleFileUpload}
              disabled={uploading}
              id="pcap-upload"
            />
            <label htmlFor="pcap-upload" className="btn btn-primary">
              {uploading ? 'Uploading...' : 'Choose PCAP File'}
            </label>
          </div>
          {uploadResult && (
            <div className={uploadResult.success ? 'success' : 'error'}>
              {uploadResult.message}
            </div>
          )}
        </div>

        <div className="card">
          <h2>Background Activity</h2>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
            <div style={{ padding: '10px', border: '1px solid #eee', borderRadius: 6 }}>
              <div style={{ fontWeight: 600, marginBottom: 6 }}>Tor Data Refresh</div>
              {systemStatus?.tor_refresh?.status === 'running' ? (
                <div style={{ color: '#555' }}>
                  <div>Mode: {systemStatus?.tor_refresh?.mode || 'auto'}</div>
                  <div>Phase: {systemStatus?.tor_refresh?.progress?.phase || 'fetch'}</div>
                  <div>Progress: {systemStatus?.tor_refresh?.progress?.percent || 0}%</div>
                </div>
              ) : (
                <div style={{ color: '#777' }}>Idle</div>
              )}
            </div>
            <div style={{ padding: '10px', border: '1px solid #eee', borderRadius: 6 }}>
              <div style={{ fontWeight: 600, marginBottom: 6 }}>PCAP Processing</div>
              {systemStatus?.pcap?.status === 'processing' ? (
                <div style={{ color: '#555' }}>
                  <div>File: {systemStatus?.pcap?.filename || systemStatus?.pcap?.file_id}</div>
                  <div>Started: {systemStatus?.pcap?.started_at}</div>
                  <div>Status: Processing</div>
                </div>
              ) : systemStatus?.pcap?.status === 'done' ? (
                <div style={{ color: '#2d7' }}>
                  <div>Flows: {systemStatus?.pcap?.flows_extracted || 0}</div>
                  <div>Tor Flows: {systemStatus?.pcap?.tor_flows_detected || 0}</div>
                  <div>Completed: {systemStatus?.pcap?.finished_at}</div>
                </div>
              ) : systemStatus?.pcap?.status === 'error' ? (
                <div style={{ color: '#c33' }}>
                  <div>Error: {systemStatus?.pcap?.message || 'Unknown error'}</div>
                  <div>Time: {systemStatus?.pcap?.finished_at}</div>
                </div>
              ) : (
                <div style={{ color: '#777' }}>Idle</div>
              )}
            </div>
          </div>
        </div>

        <div className="card">
          <h2>Live Tor Traffic Capture</h2>
          <p style={{ marginBottom: '15px', color: '#666' }}>
            Don't have a PCAP file? Automatically capture Tor traffic from your system.
          </p>
          
          {torStatus && (
            <div style={{ 
              marginBottom: '15px', 
              padding: '15px', 
              backgroundColor: torStatus.running ? '#d4edda' : (torStatus.tor_installed === false ? '#fff3cd' : '#f8d7da'),
              border: `1px solid ${torStatus.running ? '#c3e6cb' : (torStatus.tor_installed === false ? '#ffc107' : '#f5c6cb')}`,
              borderRadius: '4px'
            }}>
              <strong>Tor Status:</strong> {torStatus.running ? '✓ Running' : '✗ Not Running'}
              <br />
              <small>{torStatus.message}</small>
              {torStatus.recommendation && (
                <>
                  <br />
                  <div style={{ 
                    marginTop: '10px', 
                    padding: '10px', 
                    backgroundColor: torStatus.tor_installed === false ? '#fff3cd' : 'transparent',
                    borderRadius: '4px',
                    border: torStatus.tor_installed === false ? '1px solid #ffc107' : 'none'
                  }}>
                    <strong style={{ color: torStatus.tor_installed === false ? '#856404' : '#856404' }}>
                      {torStatus.tor_installed === false ? '⚠️ Tor Not Installed' : '💡 Recommendation'}
                    </strong>
                    <br />
                    <small style={{ color: '#856404' }}>{torStatus.recommendation}</small>
                    {torStatus.tor_installed === false && (
                      <>
                        <br />
                        <a 
                          href="https://www.torproject.org/download/" 
                          target="_blank" 
                          rel="noopener noreferrer"
                          style={{
                            display: 'inline-block',
                            marginTop: '8px',
                            padding: '6px 12px',
                            backgroundColor: '#007bff',
                            color: 'white',
                            textDecoration: 'none',
                            borderRadius: '4px',
                            fontSize: '0.9em'
                          }}
                        >
                          📥 Download Tor Browser
                        </a>
                      </>
                    )}
                  </div>
                </>
              )}
              {!torStatus.running && torStatus.tor_installed !== false && (
                <div style={{ marginTop: '10px' }}>
                  <button
                    className="btn btn-sm btn-info"
                    onClick={generateTestTraffic}
                    style={{ fontSize: '0.85em', padding: '5px 10px' }}
                  >
                    Generate Test Traffic
                  </button>
                </div>
              )}
            </div>
          )}
          
          {!capturing ? (
            <div>
              {interfaces.length > 0 && (
                <div style={{ marginBottom: '15px' }}>
                  <label style={{ display: 'block', marginBottom: '5px' }}>
                    Network Interface:
                  </label>
                <select
                  value={selectedInterface || ''}
                  onChange={(e) => setSelectedInterface(e.target.value)}
                  style={{ padding: '8px', width: '100%', maxWidth: '300px' }}
                >
                  <option value="">Auto Detect (Recommended)</option>
                  {interfaces.map(iface => (
                    <option key={iface.scapy_name} value={iface.scapy_name}>{iface.friendly_name}</option>
                  ))}
                </select>
              </div>
            )}
              
              <div style={{ marginBottom: '15px' }}>
                <label style={{ display: 'block', marginBottom: '5px' }}>
                  Capture Duration: <strong>60 seconds</strong> (fixed)
                </label>
                <p style={{ fontSize: '0.85em', color: '#666', marginTop: '5px' }}>
                  All captures run for exactly 60 seconds
                </p>
              </div>
              
              <button
                className="btn btn-success"
                onClick={() => {
                  startLiveCapture(60)  // Always 60 seconds
                }}
                disabled={capturing || uploading || (torStatus && !torStatus.running)}
                title={torStatus && !torStatus.running ? 'Start Tor first to capture traffic' : ''}
              >
                Start Live Capture (60s)
              </button>
              
              <p style={{ marginTop: '15px', fontSize: '0.9em', color: '#666' }}>
                <strong>Note:</strong> Live capture requires root privileges or CAP_NET_RAW capability.
                The system will automatically detect and capture Tor traffic.
              </p>
            </div>
          ) : (
            <div>
              <div style={{ marginBottom: '15px' }}>
                <p><strong>Status:</strong> Capturing Tor traffic...</p>
                {captureStatus && (
                  <div style={{ fontSize: '0.9em', color: '#666', marginTop: '10px' }}>
                    <p>Duration: {Math.floor(captureStatus.duration || 0)}s</p>
                    <p>Packets captured: {captureStatus.packet_count || 0}</p>
                    <p>Tor packets: {captureStatus.tor_packet_count || 0}</p>
                  </div>
                )}
              </div>
              
              <button
                className="btn btn-danger"
                onClick={stopLiveCapture}
              >
                Stop Capture
              </button>
              
              {savedPcap && (
                <div style={{ marginTop: '15px' }}>
                  <a
                    href={savedPcap.path}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-secondary"
                  >
                    Download PCAP ({savedPcap.filename})
                  </a>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="stats-grid">
          <div className="stat-card">
            <h3>Total Flows</h3>
            <p className="stat-value">{stats?.total_flows || 0}</p>
          </div>
          <div className="stat-card">
            <h3>Tor Flows Detected</h3>
            <p className="stat-value">{stats?.tor_flows || 0}</p>
          </div>
          <div className="stat-card">
            <h3>Analysis Results</h3>
            <p className="stat-value">{stats?.analysis_results || 0}</p>
          </div>
          {((stats?.top_guards || 0) > 0) && (
            <div className="stat-card">
              <h3>Top Guard Estimates</h3>
              <p className="stat-value">{stats?.top_guards || 0}</p>
            </div>
          )}
        </div>

        <div className="card">
          <h2>Flow Statistics</h2>
          {chartsReady && Recharts ? (
            <Recharts.ResponsiveContainer width="100%" height={300}>
              <Recharts.BarChart data={chartData}>
                <Recharts.CartesianGrid strokeDasharray="3 3" />
                <Recharts.XAxis dataKey="name" />
                <Recharts.YAxis allowDecimals={false} domain={[0, 'dataMax + 2']} />
                <Recharts.Tooltip />
                <Recharts.Legend />
                <Recharts.Bar dataKey="value" fill="#3498db" />
              </Recharts.BarChart>
            </Recharts.ResponsiveContainer>
          ) : (
            <div style={{ height: 300, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#666' }}>
              Preparing chart…
            </div>
          )}
        </div>

        <div className="card">
          <h2>Quick Actions</h2>
          <div className="actions-grid">
            <button
              className="btn btn-primary btn-stable"
              onClick={() => navigate('/flows')}
            >
              Analyze Flows
            </button>
            <button
              className="btn btn-danger"
              onClick={async (e) => {
                const button = e.currentTarget
                const originalText = button.textContent
                
                // Confirmation dialog
                const confirmed = window.confirm(
                  `Are you sure you want to delete ALL flows from the database?\n\n` +
                  `This action cannot be undone!\n\n` +
                  `Total flows: ${stats?.total_flows || 0}`
                )
                
                if (!confirmed) {
                  return
                }
                
                try {
                  button.disabled = true
                  button.textContent = 'Deleting...'
                  
                  const response = await axios.delete(`${API_BASE}/flows/clear-all`)
                  
                  button.textContent = originalText
                  button.disabled = false
                  
                  alert(`Success!\n\n${response.data.message || `Deleted ${response.data.deleted_count || 0} flows`}`)
                  fetchStats()
                } catch (error) {
                  button.disabled = false
                  button.textContent = originalText
                  alert('Error clearing flows: ' + (error.response?.data?.detail || error.message))
                }
              }}
            >
              Clear All Flows
            </button>
            <button
              className="btn btn-success"
              onClick={async (e) => {
                const button = e.currentTarget
                const originalText = button.textContent
                try {
                  button.disabled = true
                  button.textContent = 'Refreshing...'
                  
                  // Open progress modal
                  setRefreshProgress({
                    isOpen: true,
                    progress: 0,
                    phase: 'initializing',
                    message: 'Starting refresh...'
                  })
                  
                  const response = await axios.post(`${API_BASE}/refresh-tor-data`, {}, {
                    timeout: 200000 // 3.3 minutes timeout (to match backend 180s + buffer)
                  })
                  
                  button.textContent = originalText
                  button.disabled = false
                  
                  const data = response.data
                  const relayCount = data.relays_loaded || 0
                  const guards = data.guards || 0
                  const exits = data.exits || 0
                  const middle = data.middle || 0
                  
                  // Update progress to complete
                  setRefreshProgress(prev => ({
                    ...prev,
                    progress: 100,
                    phase: 'complete',
                    message: `Successfully loaded ${relayCount} relays!`
                  }))
                  
                  // Close modal after showing success
                  setTimeout(() => {
                    setRefreshProgress(prev => ({ ...prev, isOpen: false }))
                    alert(`Tor data refreshed successfully!\n\n` +
                      `Total Relays: ${relayCount}\n` +
                      `  • Guards: ${guards}\n` +
                      `  • Exits: ${exits}\n` +
                      `  • Middle: ${middle}\n\n` +
                      `You can now view the network map.`)
                  }, 1500)
                  
                  fetchStats()
                } catch (error) {
                  button.disabled = false
                  button.textContent = originalText
                  setRefreshProgress(prev => ({ ...prev, isOpen: false }))
                  const errorMsg = error.response?.data?.detail || error.message || 'Unknown error'
                  alert(`Error refreshing Tor data:\n\n${errorMsg}\n\nPlease check:\n- Internet connection\n- Onionoo API accessibility\n- Server logs for details`)
                }
              }}
            >
              Refresh Tor Data
            </button>
            <a
              href={`${API_BASE}/generate-report`}
              className="btn btn-primary"
              target="_blank"
            >
              Download PDF Report
            </a>
          </div>
        </div>
      </div>
      
      <RefreshProgressModal
        isOpen={refreshProgress.isOpen}
        onClose={() => setRefreshProgress(prev => ({ ...prev, isOpen: false }))}
        progress={refreshProgress.progress}
        phase={refreshProgress.phase}
        message={refreshProgress.message}
      />
    </div>
  )
}

export default Dashboard

