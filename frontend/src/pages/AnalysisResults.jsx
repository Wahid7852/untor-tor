import React, { useState, useEffect } from 'react'
import axios from 'axios'
import { LineChart, Line, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from 'recharts'
import './AnalysisResults.css'

const API_BASE = '/api/v1'

function AnalysisResults() {
  const [results, setResults] = useState([])
  const [guards, setGuards] = useState([])
  const [loading, setLoading] = useState(true)
  const [selectedResult, setSelectedResult] = useState(null)

  useEffect(() => {
    fetchData()
  }, [])

  const fetchData = async () => {
    setLoading(true)
    try {
      const [resultsRes, guardsRes] = await Promise.all([
        axios.get(`${API_BASE}/analysis-results?limit=100`),
        axios.get(`${API_BASE}/guard-estimates?limit=10`)
      ])
      setResults(resultsRes.data.results)
      setGuards(guardsRes.data.guards)
    } catch (error) {
      console.error('Error fetching data:', error)
    } finally {
      setLoading(false)
    }
  }

  const viewPath = async (flowId) => {
    try {
      const response = await axios.get(`${API_BASE}/reconstruct-path/${flowId}`)
      setSelectedResult(response.data)
    } catch (error) {
      alert('Error fetching path: ' + error.message)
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
              No analysis results yet. Go to Flow Viewer and click "Analyze" on individual flows, 
              or use "Analyze All Flows" from the Dashboard to analyze all Tor flows.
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

  return (
    <div className="analysis-results">
      <div className="container">
        <h1>Analysis Results</h1>

        <div className="card">
          <h2>Top Guard Estimates</h2>
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={guardProbData}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="name" />
              <YAxis />
              <Tooltip />
              <Legend />
              <Bar dataKey="probability" fill="#3498db" name="Probability %" />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <h2>Confidence Evolution</h2>
          <ResponsiveContainer width="100%" height={300}>
            <LineChart data={confidenceData}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="flow" />
              <YAxis />
              <Tooltip />
              <Legend />
              <Line type="monotone" dataKey="confidence" stroke="#3498db" name="Path Confidence %" />
              <Line type="monotone" dataKey="guard_confidence" stroke="#e74c3c" name="Guard Confidence %" />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <h2>Analysis Results ({results.length})</h2>
          <table className="table">
            <thead>
              <tr>
                <th>Flow ID</th>
                <th>Exit Node</th>
                <th>Guard Node</th>
                <th>Path Confidence</th>
                <th>Guard Confidence</th>
                <th>Exit Match Score</th>
                <th>Device Attribution</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {results.map(result => (
                <tr key={result.id}>
                  <td>{result.flow_id.substring(0, 12)}...</td>
                  <td>{result.exit_fingerprint ? result.exit_fingerprint.substring(0, 12) + '...' : 'N/A'}</td>
                  <td>{result.guard_fingerprint ? result.guard_fingerprint.substring(0, 12) + '...' : 'N/A'}</td>
                  <td>
                    {result.path_confidence !== null
                      ? (result.path_confidence * 100).toFixed(1) + '%'
                      : 'N/A'}
                  </td>
                  <td>
                    {result.guard_confidence !== null
                      ? (result.guard_confidence * 100).toFixed(1) + '%'
                      : 'N/A'}
                  </td>
                  <td>
                    {result.exit_match_score !== null
                      ? result.exit_match_score.toFixed(3)
                      : 'N/A'}
                  </td>
                  <td>
                    {result.device_attribution_confidence !== null && result.device_attribution_confidence !== undefined ? (
                      <div>
                        <span className={result.device_attribution_confidence > 0.6 ? 'badge badge-tor' : 'badge'}>
                          {(result.device_attribution_confidence * 100).toFixed(1)}%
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

        {selectedResult && (
          <div className="card">
            <h2>Reconstructed Path</h2>
            <div className="immersive-path">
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
            <div className="path-visualization">
              <div className="path-node guard">
                <h3>Guard Node</h3>
                {selectedResult.path.guard ? (
                  <div>
                    <p><strong>ID:</strong> {selectedResult.path.guard.id}</p>
                    <p><strong>IP:</strong> {selectedResult.path.guard.ip_address}</p>
                    <p><strong>Country:</strong> {selectedResult.path.guard.country || 'Unknown'}</p>
                    <p><strong>Bandwidth:</strong> {(selectedResult.path.guard.bandwidth || 0).toLocaleString()} B/s</p>
                  </div>
                ) : (
                  <p>Not identified</p>
                )}
              </div>
              <div className="path-arrow">→</div>
              <div className="path-node middle">
                <h3>Middle Node</h3>
                {selectedResult.path.middle ? (
                  <div>
                    <p><strong>ID:</strong> {selectedResult.path.middle.id}</p>
                    <p><strong>IP:</strong> {selectedResult.path.middle.ip_address}</p>
                    <p><strong>Country:</strong> {selectedResult.path.middle.country || 'Unknown'}</p>
                    <p><strong>Bandwidth:</strong> {(selectedResult.path.middle.bandwidth || 0).toLocaleString()} B/s</p>
                  </div>
                ) : (
                  <p>Not identified</p>
                )}
              </div>
              <div className="path-arrow">→</div>
              <div className="path-node exit">
                <h3>Exit Node</h3>
                {selectedResult.path.exit ? (
                  <div>
                    <p><strong>ID:</strong> {selectedResult.path.exit.id}</p>
                    <p><strong>IP:</strong> {selectedResult.path.exit.ip_address}</p>
                    <p><strong>Country:</strong> {selectedResult.path.exit.country || 'Unknown'}</p>
                    <p><strong>Bandwidth:</strong> {(selectedResult.path.exit.bandwidth || 0).toLocaleString()} B/s</p>
                  </div>
                ) : (
                  <p>Not identified</p>
                )}
              </div>
            </div>
            <div className="path-confidence">
              <p><strong>Overall Confidence:</strong> {(selectedResult.confidence * 100).toFixed(2)}%</p>
            </div>
          </div>
        )}

        <div className="card">
          <h2>Guard Probability Estimates</h2>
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

