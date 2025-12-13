import React, { useState, useEffect } from 'react'
import axios from 'axios'
import { useLocation } from 'react-router-dom'
import './AnalysisResults.css'
import { formatPct, formatNum } from '../utils/format'

const API_BASE = '/api/v1'

function AnalysisResults() {
  const [results, setResults] = useState([])
  const [guards, setGuards] = useState([])
  const [loading, setLoading] = useState(true)
  const [selectedResult, setSelectedResult] = useState(null)
  const [pathLoading, setPathLoading] = useState(false)
  const [pathError, setPathError] = useState(null)
  const [sortKey, setSortKey] = useState(null)
  const [sortDir, setSortDir] = useState('asc')
  const location = useLocation()
  const params = new URLSearchParams(location.search)
  const flowQuery = params.get('flow_id')
  const [Recharts, setRecharts] = useState(null)
  const [chartsReady, setChartsReady] = useState(false)
  const copyToClipboard = async (text) => {
    try {
      await navigator.clipboard.writeText(text)
    } catch {}
  }

  useEffect(() => {
    fetchData()
    const t = setTimeout(() => setChartsReady(true), 300)
    return () => clearTimeout(t)
  }, [flowQuery])
  
  useEffect(() => {
    if (chartsReady && !Recharts) {
      import('recharts').then(mod => setRecharts(mod)).catch(() => {})
    }
  }, [chartsReady, Recharts])

  const fetchData = async () => {
    setLoading(true)
    try {
      const [resultsRes, guardsRes] = await Promise.all([
        axios.get(flowQuery ? `${API_BASE}/analysis-results?flow_id=${flowQuery}` : `${API_BASE}/analysis-results?limit=100`),
        axios.get(`${API_BASE}/guard-estimates?limit=10`)
      ])
      setResults(resultsRes.data.results)
      setGuards(guardsRes.data.guards)
      if (flowQuery && resultsRes.data.results && resultsRes.data.results.length > 0) {
        await viewPath(flowQuery)
      }
    } catch (error) {
      console.error('Error fetching data:', error)
    } finally {
      setLoading(false)
    }
  }

  const viewPath = async (flowId) => {
    try {
      setPathLoading(true)
      setSelectedResult(null)
      setPathError(null)
      const response = await axios.get(`${API_BASE}/reconstruct-path/${flowId}?t=${Date.now()}`)
      const data = response.data
      if (data && data.path) {
        setSelectedResult(data)
      } else {
        setPathError('Path not available for this flow')
      }
    } catch (error) {
      const msg = error.response?.data?.detail || error.message || 'Unknown error'
      setPathError('Error fetching path: ' + msg)
    } finally {
      setPathLoading(false)
    }
  }

  if (loading) {
    return <div className="loading">Loading analysis results...</div>
  }

  if (results.length === 0 && guards.length === 0) {
    return (
      <div className="analysis-results">
        <div className="container">
          <h1>Analysis Results</h1>
          <div className="card">
            <p style={{ padding: '20px', textAlign: 'center', color: '#666' }}>
              No analysis results yet. Go to Flow Viewer and click "Analyze" on individual flows.
            </p>
          </div>
        </div>
      </div>
    )
  }

  const confidenceData = results.map(r => ({
    flow: r.flow_id.substring(0, 8),
    confidence: (r.path_confidence || 0) * 100,
    guard_confidence: (r.guard_confidence || 0) * 100
  }))

  const guardProbData = guards.map(g => ({
    name: g.nickname || g.fingerprint.substring(0, 8),
    probability: (g.posterior_probability || 0) * 100
  }))
  const avgConfidence = confidenceData.length
    ? confidenceData.reduce((sum, d) => sum + (isNaN(d.confidence) ? 0 : d.confidence), 0) / confidenceData.length
    : 0

  const topResult = results.reduce((best, r) => {
    if (best === null) return r
    const a = r.path_confidence ?? 0
    const b = best.path_confidence ?? 0
    return a > b ? r : best
  }, null)
  const topWhy = (() => {
    if (!topResult || !topResult.path_reasoning) return null
    const br = topResult.path_reasoning.confidence_breakdown || {}
    const parts = []
    if (br.exit_similarity !== undefined) parts.push(`exit match ${(br.exit_similarity * 100).toFixed(2)}%`)
    if (br.guard_confidence !== undefined) parts.push(`guard estimate ${(br.guard_confidence * 100).toFixed(2)}%`)
    if (br.device_attribution_confidence !== undefined) parts.push(`device clues ${(br.device_attribution_confidence * 100).toFixed(2)}%`)
    return parts.join(' • ')
  })()
  const sortedResults = [...results].sort((a, b) => {
    if (!sortKey) return 0
    const av = a[sortKey] ?? ''
    const bv = b[sortKey] ?? ''
    if (typeof av === 'number' && typeof bv === 'number') {
      return sortDir === 'asc' ? av - bv : bv - av
    }
    return sortDir === 'asc' ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av))
  })
  const requestSort = (key) => {
    if (sortKey === key) {
      setSortDir(d => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortKey(key)
      setSortDir('asc')
    }
  }
  return (
    <div className="analysis-results">
      <div className="container">
        <h1>Analysis Results</h1>
        {topResult && (
          <div className="card" style={{ borderLeft: '4px solid var(--primary)' }}>
            <h2>Recommended Path</h2>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
              <div><strong>Guard:</strong> {topResult.guard_fingerprint || 'N/A'}</div>
              <div><strong>Middle:</strong> {topResult.middle_fingerprint || 'N/A'}</div>
              <div><strong>Exit:</strong> {topResult.exit_fingerprint || 'N/A'}</div>
            </div>
            <div style={{ marginTop: 8, color: '#666' }}>
              <strong>Confidence:</strong> {(topResult.path_confidence * 100).toFixed(4)}% • <strong>Exit Match:</strong> {topResult.exit_match_score !== null ? topResult.exit_match_score.toFixed(4) : 'N/A'}
            </div>
            {topWhy && <div style={{ marginTop: 6 }}><strong>Why:</strong> {topWhy}</div>}
          </div>
        )}
        <div style={{ display: 'flex', gap: 10, marginBottom: 12 }}>
          <button
            className="btn"
            onClick={() => {
              const rows = results.map(r => ({
                flow_id: r.flow_id,
                exit_fingerprint: r.exit_fingerprint || '',
                guard_fingerprint: r.guard_fingerprint || '',
                path_confidence: r.path_confidence ?? '',
                guard_confidence: r.guard_confidence ?? '',
                exit_match_score: r.exit_match_score ?? '',
                device_attribution_confidence: r.device_attribution_confidence ?? '',
              }))
              const header = Object.keys(rows[0] || {})
              const csv = [header.join(','), ...rows.map(row => header.map(h => row[h]).join(','))].join('\\n')
              const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = `analysis_results_${Date.now()}.csv`
              a.click()
              URL.revokeObjectURL(url)
            }}
          >
            Export CSV
          </button>
          <button
            className="btn"
            onClick={() => {
              const blob = new Blob([JSON.stringify(results, null, 2)], { type: 'application/json' })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url
              a.download = `analysis_results_${Date.now()}.json`
              a.click()
              URL.revokeObjectURL(url)
            }}
          >
            Export JSON
          </button>
        </div>

        <div className="card">
          <h2>Top Guard Estimates</h2>
          {chartsReady && Recharts ? (
            <Recharts.ResponsiveContainer width="100%" height={300}>
              <Recharts.BarChart data={guardProbData}>
                <Recharts.CartesianGrid strokeDasharray="3 3" />
                <Recharts.XAxis dataKey="name" />
                <Recharts.YAxis tickFormatter={(v) => `${v.toFixed(2)}%`} />
                <Recharts.Tooltip formatter={(value) => `${Number(value).toFixed(2)}%`} />
                <Recharts.Legend />
                <Recharts.Bar dataKey="probability" fill="#3498db" name="Probability %" />
              </Recharts.BarChart>
            </Recharts.ResponsiveContainer>
          ) : (
            <div style={{ height: 300, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#666' }}>
              Preparing chart…
            </div>
          )}
        </div>

        <div className="card">
          <h2>Confidence Evolution</h2>
          <div style={{ marginBottom: 8, color: '#666' }}>
            Confidence reflects how strongly we believe the reconstructed path matches the observed flow.
          </div>
          {chartsReady && Recharts ? (
          <Recharts.ResponsiveContainer width="100%" height={300}>
            <Recharts.LineChart data={confidenceData}>
              <defs>
                <linearGradient id="confGradient" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#3498db" />
                  <stop offset="100%" stopColor="#2ecc71" />
                </linearGradient>
                <linearGradient id="guardGradient" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#e74c3c" />
                  <stop offset="100%" stopColor="#f39c12" />
                </linearGradient>
              </defs>
              <Recharts.CartesianGrid strokeDasharray="4 4" stroke="#eee" />
              <Recharts.XAxis dataKey="flow" tick={{ fill: '#666' }} />
              <Recharts.YAxis tick={{ fill: '#666' }} tickFormatter={(v) => `${v.toFixed(2)}%`} />
              <Recharts.Tooltip
                formatter={(value, name) => [`${Number(value).toFixed(2)}%`, name]}
                contentStyle={{ background: '#fff', border: '1px solid #ddd', borderRadius: 6 }}
                labelStyle={{ color: '#333' }}
              />
              <Recharts.Legend verticalAlign="top" height={36} />
              <Recharts.ReferenceLine y={avgConfidence} stroke="#999" strokeDasharray="3 3" label={{ value: `Avg ${(avgConfidence).toFixed(2)}%`, position: 'right', fill: '#666' }} />
              <Recharts.Line
                type="monotone"
                dataKey="confidence"
                stroke="url(#confGradient)"
                strokeWidth={3}
                dot={{ r: 4, stroke: '#3498db', strokeWidth: 2 }}
                activeDot={{ r: 6 }}
                name="Path Confidence %"
              />
              <Recharts.Line
                type="monotone"
                dataKey="guard_confidence"
                stroke="url(#guardGradient)"
                strokeWidth={3}
                dot={{ r: 4, stroke: '#e74c3c', strokeWidth: 2 }}
                activeDot={{ r: 6 }}
                name="Guard Confidence %"
              />
            </Recharts.LineChart>
          </Recharts.ResponsiveContainer>
          ) : (
            <div style={{ height: 300, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#666' }}>
              Preparing chart…
            </div>
          )}
        </div>

        <div className="card">
          <h2>Analysis Results ({results.length})</h2>
          <div className="table-container">
          <table className="table sticky">
            <thead>
              <tr>
                <th className="id-col" onClick={() => requestSort('flow_id')}>Flow ID</th>
                <th className="id-col" onClick={() => requestSort('exit_fingerprint')}>Exit Node</th>
                <th className="id-col" onClick={() => requestSort('guard_fingerprint')}>Guard Node</th>
                <th onClick={() => requestSort('path_confidence')}>Path Confidence</th>
                <th onClick={() => requestSort('guard_confidence')}>Guard Confidence</th>
                <th onClick={() => requestSort('exit_match_score')}>Exit Match Score</th>
                <th>Device Attribution</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {sortedResults.map(result => (
                <tr key={result.id}>
                  <td>
                    <div className="cell-id">
                      <span className="id-chip" title={result.flow_id}>{result.flow_id}</span>
                      <button className="copy-btn" onClick={() => copyToClipboard(result.flow_id)}>Copy</button>
                    </div>
                  </td>
                  <td>
                    {result.exit_fingerprint ? (
                      <div className="cell-id">
                        <span className="id-chip" title={result.exit_fingerprint}>{result.exit_fingerprint}</span>
                        <button className="copy-btn" onClick={() => copyToClipboard(result.exit_fingerprint)}>Copy</button>
                      </div>
                    ) : 'N/A'}
                  </td>
                  <td>
                    {result.guard_fingerprint ? (
                      <div className="cell-id">
                        <span className="id-chip" title={result.guard_fingerprint}>{result.guard_fingerprint}</span>
                        <button className="copy-btn" onClick={() => copyToClipboard(result.guard_fingerprint)}>Copy</button>
                      </div>
                    ) : 'N/A'}
                  </td>
                  <td>{formatPct(result.path_confidence, 4)}</td>
                  <td>{formatPct(result.guard_confidence, 4)}</td>
                  <td>{formatNum(result.exit_match_score, 4)}</td>
                  <td>
                    {result.device_attribution_confidence !== null && result.device_attribution_confidence !== undefined ? (
                      <div>
                        <span className={result.device_attribution_confidence > 0.6 ? 'badge badge-tor' : 'badge'}>
                          {formatPct(result.device_attribution_confidence, 4)}
                        </span>
                        {result.side_channel_correlation && result.side_channel_correlation.probable_same_device && (
                          <span className="badge" style={{marginLeft: '5px', backgroundColor: '#e74c3c'}}>
                            Same Device
                          </span>
                        )}
                      </div>
                    ) : (
                      'N/A'
                    )}
                  </td>
                  <td>
                    <button
                      className="btn btn-primary btn-sm"
                      onClick={() => viewPath(result.flow_id)}
                    >
                      View Path
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </div>

        {(pathLoading || selectedResult) && (
          <div className="card">
            <h2>Reconstructed Path</h2>
            {pathLoading && <div className="loading">Loading path...</div>}
            {pathError && (
              <div className="error" style={{ padding: '10px', marginBottom: '10px' }}>
                {pathError}
              </div>
            )}
            {selectedResult && (
            <>
            <div className="immersive-path" key={selectedResult.flow_id}>
              <div className="node-3d guard">
                <div className="node-title">Guard</div>
                <div className="node-body">
                  {selectedResult.path.guard ? (
                    <>
                      <div><strong>ID:</strong> {selectedResult.path.guard.id}</div>
                      <div><strong>IP:</strong> {selectedResult.path.guard.ip_address}</div>
                      <div><strong>Country:</strong> {selectedResult.path.guard.country || 'Unknown'}</div>
                    </>
                  ) : <div>Not identified</div>}
                </div>
              </div>
              <div className="path-3d-connector" />
              <div className="node-3d middle">
                <div className="node-title">Middle</div>
                <div className="node-body">
                  {selectedResult.path.middle ? (
                    <>
                      <div><strong>ID:</strong> {selectedResult.path.middle.id}</div>
                      <div><strong>IP:</strong> {selectedResult.path.middle.ip_address}</div>
                      <div><strong>Country:</strong> {selectedResult.path.middle.country || 'Unknown'}</div>
                    </>
                  ) : <div>Not identified</div>}
                </div>
              </div>
              <div className="path-3d-connector" />
              <div className="node-3d exit">
                <div className="node-title">Exit</div>
                <div className="node-body">
                  {selectedResult.path.exit ? (
                    <>
                      <div><strong>ID:</strong> {selectedResult.path.exit.id}</div>
                      <div><strong>IP:</strong> {selectedResult.path.exit.ip_address}</div>
                      <div><strong>Country:</strong> {selectedResult.path.exit.country || 'Unknown'}</div>
                    </>
                  ) : <div>Not identified</div>}
                </div>
              </div>
            </div>
            <div className="path-confidence">
              <p><strong>Overall Confidence:</strong> {(selectedResult.confidence * 100).toFixed(4)}%</p>
            </div>
            {selectedResult.reasoning && selectedResult.reasoning.confidence_breakdown && (
              <div className="path-confidence" style={{marginTop: '12px', textAlign: 'left'}}>
                <div><strong>Confidence Breakdown</strong></div>
                <div style={{marginTop: '8px'}}>
                  <div>Exit similarity: {((selectedResult.reasoning.confidence_breakdown.exit_similarity || 0) * 100).toFixed(4)}%</div>
                  <div>Guard confidence: {((selectedResult.reasoning.confidence_breakdown.guard_confidence || 0) * 100).toFixed(4)}%</div>
                  <div>
                    Device attribution: {selectedResult.reasoning.confidence_breakdown.device_attribution_confidence !== null && selectedResult.reasoning.confidence_breakdown.device_attribution_confidence !== undefined
                      ? ((selectedResult.reasoning.confidence_breakdown.device_attribution_confidence || 0) * 100).toFixed(4) + '%'
                      : 'N/A'}
                  </div>
                  {selectedResult.reasoning.confidence_breakdown.weights && (
                    <div style={{marginTop: '6px', color: '#666'}}>
                      Weights: exit {selectedResult.reasoning.confidence_breakdown.weights.exit}, guard {selectedResult.reasoning.confidence_breakdown.weights.guard}, device {selectedResult.reasoning.confidence_breakdown.weights.device_blend}
                    </div>
                  )}
                </div>
                {Array.isArray(selectedResult.reasoning.low_confidence_reasons) && selectedResult.reasoning.low_confidence_reasons.length > 0 && selectedResult.confidence < 0.5 && (
                  <div style={{marginTop: '10px'}}>
                    <div><strong>Why Confidence Is Low</strong></div>
                    <ul style={{marginTop: '6px'}}>
                      {selectedResult.reasoning.low_confidence_reasons.map((reason, idx) => (
                        <li key={idx}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
            </>
            )}
          </div>
        )}

        <div className="card">
          <h2>Guard Probability Estimates</h2>
          <div style={{ marginBottom: 8, color: '#666' }}>
            These are the top guard nodes ranked by posterior probability based on observed flows and routing models.
            Confidence reflects how strong the evidence is. Supporting flows shows how many flows contributed to the estimate.
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Guard Fingerprint</th>
                <th>Nickname</th>
                <th>IP Address</th>
                <th>Posterior Probability</th>
                <th>Confidence</th>
                <th>Supporting Flows</th>
              </tr>
            </thead>
            <tbody>
              {guards.map(guard => (
                <tr key={guard.fingerprint}>
                  <td>{guard.fingerprint.substring(0, 16)}...</td>
                  <td>{guard.nickname || 'N/A'}</td>
                  <td>{guard.ip_address}</td>
                  <td>{(guard.posterior_probability * 100).toFixed(2)}%</td>
                  <td>{(guard.confidence * 100).toFixed(2)}%</td>
                  <td>{guard.supporting_flows}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

export default AnalysisResults

