import React, { useState, useEffect, useMemo, useRef } from 'react'
import axios from 'axios'
import { useNavigate } from 'react-router-dom'
import './FlowViewer.css'
import { formatPct } from '../utils/format'

const API_BASE = '/api/v1'

function FlowViewer() {
  const [flows, setFlows] = useState([])
  const [flowCount, setFlowCount] = useState(0)
  const [torCount, setTorCount] = useState(0)
  const [loading, setLoading] = useState(true)
  const [selectedFlow, setSelectedFlow] = useState(null)
  const [analysisResult, setAnalysisResult] = useState(null)
  const [torOnly, setTorOnly] = useState(() => {
    const v = localStorage.getItem('flows_tor_only')
    return v ? v === 'true' : false
  })
  const [fastMode, setFastMode] = useState(() => {
    const v = localStorage.getItem('flows_fast_mode')
    return v ? v === 'true' : false
  })
  const [page, setPage] = useState(0)
  const [analyzingIds, setAnalyzingIds] = useState(new Set())
  const [analysisBanner, setAnalysisBanner] = useState(null)
  const pageSize = fastMode ? 40 : 20
  const navigate = useNavigate()
  const [sortKey, setSortKey] = useState(null)
  const [sortDir, setSortDir] = useState('asc')
  const [chartsReady, setChartsReady] = useState(false)
  const [Recharts, setRecharts] = useState(null)
  const etagRef = useRef(new Map())

  useEffect(() => {
    fetchFlows()
    const t = setTimeout(() => setChartsReady(true), 300)
    return () => clearTimeout(t)
  }, [torOnly, page, fastMode])
  
  useEffect(() => {
    if (chartsReady && !Recharts) {
      import('recharts').then(mod => setRecharts(mod)).catch(() => {})
    }
  }, [chartsReady, Recharts])

  const fetchFlows = async () => {
    setLoading(true)
    try {
      const params = { skip: page * pageSize, limit: pageSize, tor_only: torOnly }
      const key = `flows:${params.skip}:${params.limit}:${params.tor_only}`
      const et = etagRef.current.get(key)
      const headers = et ? { 'Cache-Control': 'no-cache', 'If-None-Match': et.etag, 'If-Modified-Since': et.lastModified || '' } : { 'Cache-Control': 'no-cache' }
      const response = await axios.get(`${API_BASE}/flows`, {
        params,
        headers,
        validateStatus: s => (s >= 200 && s < 300) || s === 304
      })
      if (response.status !== 304) {
        const data = response.data || {}
        setFlows(data.flows || [])
        setFlowCount(Number(data.count || 0))
        setTorCount(Number(data.tor_count || 0))
        const etag = response.headers?.etag
        const lastModified = response.headers?.['last-modified']
        if (etag) {
          etagRef.current.set(key, { etag, lastModified })
        }
      }
    } catch (error) {
      console.error('Error fetching flows:', error)
    } finally {
      setLoading(false)
    }
  }

  const analyzeFlow = async (flowId) => {
    if (analyzingIds.has(flowId)) return
    const next = new Set(analyzingIds)
    next.add(flowId)
    setAnalyzingIds(next)
    setAnalysisBanner({ type: 'info', message: 'Analyzing flow…' })
    try {
      const response = await axios.post(`${API_BASE}/analyze-flow/${flowId}`, null, { params: { fast_mode: fastMode } })
      const data = response.data
      
      if (data.success) {
        await fetchAnalysisResult(flowId)
        setAnalysisBanner({
          type: 'success',
          message: `Analysis complete • Confidence ${(data.confidence * 100).toFixed(4)}% • Exit match ${data.exit_match_score?.toFixed(4) || 'N/A'}`
        })
        fetchFlows()
        navigate(`/results?flow_id=${flowId}`)
      } else {
        setAnalysisBanner({ type: 'error', message: data.message || 'Analysis failed' })
      }
    } catch (error) {
      const errorMsg = error.response?.data?.detail || error.response?.data?.message || error.message
      setAnalysisBanner({ type: 'error', message: 'Error analyzing flow: ' + errorMsg })
    } finally {
      const cleared = new Set(analyzingIds)
      cleared.delete(flowId)
      setAnalyzingIds(cleared)
      setTimeout(() => setAnalysisBanner(null), 4000)
    }
  }

  const fetchAnalysisResult = async (flowId) => {
    try {
      const key = `analysis:${flowId}`
      const et = etagRef.current.get(key)
      const headers = et ? { 'Cache-Control': 'no-cache', 'If-None-Match': et.etag, 'If-Modified-Since': et.lastModified || '' } : { 'Cache-Control': 'no-cache' }
      const response = await axios.get(`${API_BASE}/analysis-results`, {
        params: { flow_id: flowId },
        headers,
        validateStatus: s => (s >= 200 && s < 300) || s === 304
      })
      if (response.status !== 304) {
        if (response.data.results && response.data.results.length > 0) {
          setAnalysisResult(response.data.results[0])
        } else {
          setAnalysisResult(null)
        }
        const etag = response.headers?.etag
        const lastModified = response.headers?.['last-modified']
        if (etag) {
          etagRef.current.set(key, { etag, lastModified })
        }
      }
    } catch (error) {
      console.error('Error fetching analysis result:', error)
      setAnalysisResult(null)
    }
  }

  useEffect(() => {
    if (selectedFlow) {
      fetchAnalysisResult(selectedFlow.id)
    } else {
      setAnalysisResult(null)
    }
  }, [selectedFlow])

  const timelineData = useMemo(() => {
    const timelineDataMap = new Map()
    flows
      .filter(f => f.start_time)
      .forEach(f => {
        const date = new Date(f.start_time)
        const timeKey = date.toISOString().substring(0, 19)
        const timeLabel = date.toLocaleString()
        if (!timelineDataMap.has(timeKey)) {
          timelineDataMap.set(timeKey, { time: timeLabel, flows: 0, tor: 0 })
        }
        const entry = timelineDataMap.get(timeKey)
        entry.flows += 1
        if (f.is_tor) entry.tor += 1
      })
    return Array.from(timelineDataMap.values()).sort((a, b) => new Date(a.time) - new Date(b.time))
  }, [flows])
 
  if (loading) {
    return <div className="loading">Loading flows...</div>
  }

  const sortedFlows = [...flows].sort((a, b) => {
    if (!sortKey) return 0
    const av = a[sortKey] ?? ''
    const bv = b[sortKey] ?? ''
    if (typeof av === 'number' && typeof bv === 'number') {
      return sortDir === 'asc' ? av - bv : bv - av
    }
    return sortDir === 'asc' ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av))
  })
  const totalPages = Math.max(1, Math.ceil(flowCount / pageSize))
  const requestSort = (key) => {
    if (sortKey === key) {
      setSortDir(d => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortKey(key)
      setSortDir('asc')
    }
  }

  return (
    <div className="flow-viewer">
      <div className="container">
        <h1>Flow Viewer</h1>
        <div style={{ display: 'flex', gap: 10, marginBottom: 12 }}>
          <button
            className="btn"
            onClick={() => {
              const rows = flows.map(f => ({
                id: f.id,
                src_ip: f.src_ip,
                dst_ip: f.dst_ip,
                src_port: f.src_port,
                dst_port: f.dst_port,
                protocol: f.protocol,
                start_time: f.start_time,
                is_tor: f.is_tor,
                tor_confidence: f.tor_confidence ?? ''
              }))
              const header = Object.keys(rows[0] || {})
              const csv = [header.join(','), ...rows.map(row => header.map(h => row[h]).join(','))].join('\\n')
              const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = `flows_${Date.now()}.csv`
              a.click()
              URL.revokeObjectURL(url)
            }}
          >
            Export CSV
          </button>
          <button
            className="btn"
            onClick={() => {
              const blob = new Blob([JSON.stringify(flows, null, 2)], { type: 'application/json' })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = `flows_${Date.now()}.json`
              a.click()
              URL.revokeObjectURL(url)
            }}
          >
            Export JSON
          </button>
        </div>
        {analysisBanner && (
          <div className={`banner ${analysisBanner.type}`}>
            <div className="banner-content">
              <div className="spinner" />
              <span>{analysisBanner.message}</span>
            </div>
          </div>
        )}

        <div className="card">
          <div className="filters">
            <label>
              <input
                type="checkbox"
                checked={torOnly}
                onChange={(e) => {
                  setTorOnly(e.target.checked)
                  setPage(0)
                  localStorage.setItem('flows_tor_only', String(e.target.checked))
                }}
              />
              Show Tor flows only
            </label>
            <label style={{ marginLeft: 12 }}>
              <input
                type="checkbox"
                checked={fastMode}
                onChange={(e) => {
                  setFastMode(e.target.checked)
                  setPage(0)
                  localStorage.setItem('flows_fast_mode', String(e.target.checked))
                }}
              />
              Fast mode
            </label>
            <div style={{ marginLeft: 12, color: '#666' }}>
              Showing {flows.length} of {flowCount} • Tor flows: {torCount}
            </div>
            <button className="btn btn-primary" onClick={fetchFlows}>
              Refresh
            </button>
            <button
              className="btn btn-success"
              style={{ marginLeft: 8 }}
              onClick={async () => {
                const visible = sortedFlows.filter(f => f.is_tor)
                setAnalysisBanner({ type: 'info', message: `Analyzing ${visible.length} visible flows...` })
                const ids = visible.map(f => f.id)
                const next = new Set(analyzingIds)
                ids.forEach(id => next.add(id))
                setAnalyzingIds(next)
                try {
                  const response = await axios.post(`${API_BASE}/analyze-flows-async`, { flow_ids: ids, defer_persist: true, skip_side_channel: true, fast_mode: fastMode, concurrency: Math.min(12, (navigator.hardwareConcurrency || 8) * 2) })
                  const jobId = response.data?.job_id
                  if (!jobId) throw new Error('No job id')
                  let lastDone = 0
                  const poll = async () => {
                    try {
                      const s = await axios.get(`${API_BASE}/analysis/job-status/${jobId}`, { validateStatus: ss => (ss >= 200 && ss < 300) || ss === 304 })
                      const st = s.data || {}
                      const done = st.done || 0
                      const total = st.total || ids.length
                      const failed = st.failed || 0
                      lastDone = done
                      setAnalysisBanner({ type: 'info', message: `Analyzing ${done}/${total} • ${failed} failed...` })
                      if (st.status === 'complete' || done >= total) {
                        setAnalysisBanner({ type: 'success', message: `Analyzed ${done}/${total} • ${failed} failed. Refreshing...` })
                        await fetchFlows()
                        if (fastMode) {
                          navigate('/results')
                        }
                        setTimeout(() => setAnalysisBanner(null), 2500)
                        return true
                      }
                      return false
                    } catch {
                      return false
                    }
                  }
                  let finished = await poll()
                  let tries = 0
                  while (!finished && tries < 120) {
                    await new Promise(r => setTimeout(r, 1000))
                    finished = await poll()
                    tries++
                  }
                } catch (e) {
                  if (e?.response?.status === 404) {
                    try {
                      await Promise.all(ids.map(id => axios.post(`${API_BASE}/analyze-flow/${id}`, null, { params: { defer_persist: true, skip_side_channel: true, fast_mode: fastMode } })))
                      setAnalysisBanner({ type: 'success', message: `Analyzed ${ids.length} flows via fallback. Refreshing...` })
                      await fetchFlows()
                      setTimeout(() => setAnalysisBanner(null), 3000)
                    } catch (err) {
                      setAnalysisBanner({ type: 'error', message: 'Error analyzing some flows' })
                      setTimeout(() => setAnalysisBanner(null), 4000)
                    }
                  } else {
                    setAnalysisBanner({ type: 'error', message: 'Error analyzing some flows' })
                    setTimeout(() => setAnalysisBanner(null), 4000)
                  }
                } finally {
                  const cleared = new Set(analyzingIds)
                  ids.forEach(id => cleared.delete(id))
                  setAnalyzingIds(cleared)
                }
              }}
            >
              Analyze Visible
            </button>
          </div>

          <div className="timeline-chart">
            <h3>Flow Timeline</h3>
            {chartsReady && Recharts ? (
              <Recharts.ResponsiveContainer width="100%" height={200}>
                <Recharts.LineChart data={timelineData}>
                  <Recharts.CartesianGrid strokeDasharray="3 3" />
                  <Recharts.XAxis dataKey="time" />
                  <Recharts.YAxis allowDecimals={false} />
                  <Recharts.Tooltip />
                  <Recharts.Legend />
                  <Recharts.Line type="monotone" dataKey="flows" stroke="#3498db" name="All Flows" />
                  <Recharts.Line type="monotone" dataKey="tor" stroke="#e74c3c" name="Tor Flows" />
                </Recharts.LineChart>
              </Recharts.ResponsiveContainer>
            ) : (
              <div style={{ height: 200, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#666' }}>
                Preparing chart…
              </div>
            )}
          </div>
        </div>

        <div className="card">
          <h2>Flows ({flowCount})</h2>
          <table className="table sticky">
            <thead>
              <tr>
                <th onClick={() => requestSort('src_ip')}>Source IP</th>
                <th onClick={() => requestSort('dst_ip')}>Dest IP</th>
                <th onClick={() => requestSort('src_port')}>Source Port</th>
                <th onClick={() => requestSort('dst_port')}>Dest Port</th>
                <th onClick={() => requestSort('protocol')}>Protocol</th>
                <th onClick={() => requestSort('start_time')}>Start Time</th>
                <th onClick={() => requestSort('is_tor')}>Tor</th>
                <th onClick={() => requestSort('tor_confidence')}>Confidence</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {sortedFlows.map(flow => (
                <tr
                  key={flow.id}
                  className={selectedFlow?.id === flow.id ? 'selected' : ''}
                  onClick={() => setSelectedFlow(flow)}
                >
                  <td>{flow.src_ip}</td>
                  <td>{flow.dst_ip}</td>
                  <td>{flow.src_port}</td>
                  <td>{flow.dst_port}</td>
                  <td>{flow.protocol}</td>
                  <td>{flow.start_time ? new Date(flow.start_time).toLocaleString() : 'N/A'}</td>
                  <td>
                    {flow.is_tor ? (
                      <span className="badge badge-tor">Yes</span>
                    ) : (
                      <span className="badge">No</span>
                    )}
                  </td>
                  <td>{formatPct(flow.tor_confidence, 4)}</td>
                  <td>
                    <button
                      className="btn btn-primary btn-sm btn-stable"
                      disabled={analyzingIds.has(flow.id)}
                      onClick={(e) => {
                        e.stopPropagation()
                        analyzeFlow(flow.id)
                      }}
                    >
                      {analyzingIds.has(flow.id) ? (
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                          <span className="spinner spinner-inline" />
                          Analyzing…
                        </span>
                      ) : 'Analyze'}
                    </button>
                    <button
                      className="btn btn-success btn-sm btn-stable"
                      style={{ marginLeft: 8 }}
                      onClick={(e) => {
                        e.stopPropagation()
                        navigate(`/results?flow_id=${flow.id}`)
                      }}
                    >
                      View Analysis
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="pagination">
            <button
              className="btn"
              disabled={page === 0}
              onClick={() => setPage(p => Math.max(0, p - 1))}
            >
              Previous
            </button>
            <span>Page {page + 1} of {totalPages}</span>
            <button
              className="btn"
              disabled={(page + 1) >= totalPages}
              onClick={() => setPage(p => p + 1)}
            >
              Next
            </button>
          </div>
        </div>

        {selectedFlow && (
          <div className="card">
            <h2>Flow Details</h2>
            <div className="flow-details">
              <div className="detail-row">
                <strong>Flow ID:</strong> {selectedFlow.id}
              </div>
              <div className="detail-row">
                <strong>Source:</strong> {selectedFlow.src_ip}:{selectedFlow.src_port}
              </div>
              <div className="detail-row">
                <strong>Destination:</strong> {selectedFlow.dst_ip}:{selectedFlow.dst_port}
              </div>
              <div className="detail-row">
                <strong>Protocol:</strong> {selectedFlow.protocol}
              </div>
              <div className="detail-row">
                <strong>Tor Detected:</strong> {selectedFlow.is_tor ? 'Yes' : 'No'}
              </div>
              {selectedFlow.tor_confidence !== null && (
                <div className="detail-row">
                  <strong>Tor Confidence:</strong> {(selectedFlow.tor_confidence * 100).toFixed(2)}%
                </div>
              )}
            </div>

            {analysisResult && (
              <div className="flow-details" style={{ marginTop: '20px', paddingTop: '20px', borderTop: '1px solid var(--border-color)' }}>
                <h3>Analysis Results</h3>
                <div className="detail-row">
                  <div className="result-summary">
                    <div className="summary-row">
                      <span>Path Confidence</span>
                      <div className="bar"><div className="bar-fill" style={{ width: `${(analysisResult.path_confidence || 0) * 100}%` }} /></div>
                      <span className="value">{analysisResult.path_confidence !== null ? (analysisResult.path_confidence * 100).toFixed(4) + '%' : 'N/A'}</span>
                    </div>
                    <div className="summary-row">
                      <span>Guard Confidence</span>
                      <div className="bar"><div className="bar-fill alt" style={{ width: `${(analysisResult.guard_confidence || 0) * 100}%` }} /></div>
                      <span className="value">{analysisResult.guard_confidence !== null ? (analysisResult.guard_confidence * 100).toFixed(4) + '%' : 'N/A'}</span>
                    </div>
                    <div className="summary-kv">
                      <div><strong>Exit Node:</strong> {analysisResult.exit_fingerprint ? analysisResult.exit_fingerprint.substring(0, 16) + '...' : 'N/A'}</div>
                      <div><strong>Guard Node:</strong> {analysisResult.guard_fingerprint ? analysisResult.guard_fingerprint.substring(0, 16) + '...' : 'N/A'}</div>
                      <div><strong>Middle Node:</strong> {analysisResult.middle_fingerprint ? analysisResult.middle_fingerprint.substring(0, 16) + '...' : 'N/A'}</div>
                      <div><strong>Exit Match Score:</strong> {analysisResult.exit_match_score !== null ? analysisResult.exit_match_score.toFixed(4) : 'N/A'}</div>
                    </div>
                  </div>
                </div>
                {analysisResult.path_reasoning && analysisResult.path_reasoning.confidence_breakdown && (
                  <div className="detail-row">
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
                      <div><strong>Exit similarity:</strong> {((analysisResult.path_reasoning.confidence_breakdown.exit_similarity || 0) * 100).toFixed(4)}%</div>
                      <div><strong>Guard confidence:</strong> {((analysisResult.path_reasoning.confidence_breakdown.guard_confidence || 0) * 100).toFixed(4)}%</div>
                      <div><strong>Device attribution:</strong> {analysisResult.path_reasoning.confidence_breakdown.device_attribution_confidence !== null && analysisResult.path_reasoning.confidence_breakdown.device_attribution_confidence !== undefined ? ((analysisResult.path_reasoning.confidence_breakdown.device_attribution_confidence || 0) * 100).toFixed(4) + '%' : 'N/A'}</div>
                    </div>
                    {chartsReady && Recharts ? (
                      <div style={{ marginTop: 12 }}>
                        <Recharts.ResponsiveContainer width="100%" height={220}>
                          <Recharts.BarChart data={[
                            { name: 'Exit', value: (analysisResult.path_reasoning.confidence_breakdown.exit_similarity || 0) * 100 },
                            { name: 'Guard', value: (analysisResult.path_reasoning.confidence_breakdown.guard_confidence || 0) * 100 },
                            { name: 'Device', value: (analysisResult.path_reasoning.confidence_breakdown.device_attribution_confidence || 0) * 100 }
                          ]}>
                            <Recharts.CartesianGrid strokeDasharray="3 3" />
                            <Recharts.XAxis dataKey="name" />
                            <Recharts.YAxis tickFormatter={(v) => `${Number(v).toFixed(2)}%`} />
                            <Recharts.Tooltip formatter={(value) => `${Number(value).toFixed(2)}%`} />
                            <Recharts.Bar dataKey="value" fill="#6c5ce7" name="Contribution %" />
                          </Recharts.BarChart>
                        </Recharts.ResponsiveContainer>
                      </div>
                    ) : null}
                    {Array.isArray(analysisResult.path_reasoning.low_confidence_reasons) && analysisResult.path_reasoning.low_confidence_reasons.length > 0 && (
                      <div style={{ marginTop: 10 }}>
                        <strong>Confidence Breakdown Reasons:</strong>
                        <ul style={{ marginTop: 6 }}>
                          {analysisResult.path_reasoning.low_confidence_reasons.map((r, idx) => <li key={idx}>{r}</li>)}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
                {analysisResult.device_attribution_confidence !== null && analysisResult.device_attribution_confidence !== undefined && (
                  <>
                    <div className="detail-row">
                      <strong>Device Attribution Confidence:</strong> {(analysisResult.device_attribution_confidence * 100).toFixed(4)}%
                    </div>
                    {analysisResult.side_channel_correlation && analysisResult.side_channel_correlation.probable_same_device && (
                      <div className="detail-row">
                        <strong>Same Device Detected:</strong> <span className="badge badge-tor">Yes</span>
                      </div>
                    )}
                    {analysisResult.side_channel_correlation && analysisResult.side_channel_correlation.observed_os_fingerprint && (
                      <div className="detail-row">
                        <strong>OS Fingerprint:</strong> {JSON.stringify(analysisResult.side_channel_correlation.observed_os_fingerprint, null, 2).substring(0, 100)}...
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {selectedFlow.is_tor && !analysisResult && (
              <div style={{ marginTop: '20px', paddingTop: '20px', borderTop: '1px solid #ddd' }}>
                <p style={{ color: '#666' }}>No analysis results yet. Click "Analyze" button to analyze this flow.</p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}

export default FlowViewer


