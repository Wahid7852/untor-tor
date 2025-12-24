import React, { useState, useEffect, useRef, useLayoutEffect, useMemo } from 'react'
import axios from 'axios'
import { useLocation } from 'react-router-dom'
import './AnalysisResults.css'
import { formatPct, formatNum } from '../utils/format'

const API_BASE = '/api/v1'

function AnalysisResults() {
  const [results, setResults] = useState([])
  const [guards, setGuards] = useState([])
  const [exits, setExits] = useState([])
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
  const etagRef = useRef(new Map())
  const pathSectionRef = useRef(null)
  const copyToClipboard = async (text) => {
    try {
      await navigator.clipboard.writeText(text)
    } catch {}
  }

  const hashStringToSeed = (s) => {
    const str = String(s || '')
    let h = 2166136261
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i)
      h = Math.imul(h, 16777619)
    }
    return h >>> 0
  }

  const mulberry32 = (a) => {
    let t = a >>> 0
    return () => {
      t += 0x6D2B79F5
      let r = Math.imul(t ^ (t >>> 15), 1 | t)
      r ^= r + Math.imul(r ^ (r >>> 7), 61 | r)
      return ((r ^ (r >>> 14)) >>> 0) / 4294967296
    }
  }

  const seededShuffle = (arr, seedStr) => {
    const seed = hashStringToSeed(seedStr)
    const rng = mulberry32(seed)
    const out = Array.isArray(arr) ? arr.slice() : []
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1))
      const tmp = out[i]
      out[i] = out[j]
      out[j] = tmp
    }
    return out
  }

  const buildReconstructedGraphModel = (data, seedStr) => {
    const fallbackGuard = data?.paths?.likely?.[0]?.guard
    const fallbackExit = data?.paths?.likely?.[0]?.exit
    const guard = data?.path?.guard || fallbackGuard
    const exit = data?.path?.exit || fallbackExit
    const likely = data?.paths?.likely
    if (!guard || !exit || !Array.isArray(likely) || likely.length === 0) return null

    const shown = likely.slice(0, 20)
    const best = shown.reduce((cur, p) => {
      if (!cur) return p
      const a = typeof p?.confidence === 'number' ? p.confidence : -1
      const b = typeof cur?.confidence === 'number' ? cur.confidence : -1
      return a > b ? p : cur
    }, null)
    const bestMids = Array.isArray(best?.middles) ? best.middles : (best?.middle ? [best.middle] : [])
    const bestConfidence = typeof best?.confidence === 'number' ? best.confidence : null

    const randomized = seededShuffle(shown, seedStr || data?.flow_id || '')
    const chains = randomized.map((p) => {
      const mids = Array.isArray(p?.middles) ? p.middles : (p?.middle ? [p.middle] : [])
      return { chain: mids.filter(Boolean), confidence: typeof p?.confidence === 'number' ? p.confidence : 0 }
    })
    const maxDepth = Math.max(1, ...chains.map(c => c.chain.length))
    const exitLevel = maxDepth + 1

    const levels = Array.from({ length: exitLevel + 1 }, () => new Map())
    const guardKey = `guard:${guard.id}`
    const exitKey = `exit:${exit.id}`
    levels[0].set(guardKey, { key: guardKey, type: 'guard', node: guard, level: 0 })
    levels[exitLevel].set(exitKey, { key: exitKey, type: 'exit', node: exit, level: exitLevel })

    const edgeMap = new Map()
    const edgeKey = (a, b) => `${a}->${b}`
    const addEdge = (from, to, conf) => {
      const k = edgeKey(from, to)
      const cur = edgeMap.get(k)
      if (!cur || (conf > cur.maxConfidence)) edgeMap.set(k, { key: k, from, to, maxConfidence: conf })
    }

    for (const { chain, confidence } of chains) {
      let from = guardKey
      for (let i = 0; i < chain.length; i++) {
        const mid = chain[i]
        const level = i + 1
        const midKey = `mid:${level}:${mid.id}`
        if (!levels[level].has(midKey)) levels[level].set(midKey, { key: midKey, type: 'middle', node: mid, level })
        addEdge(from, midKey, confidence)
        from = midKey
      }
      addEdge(from, exitKey, confidence)
    }

    const bestNodeKeys = new Set([guardKey, exitKey])
    for (let i = 0; i < bestMids.length; i++) {
      const mid = bestMids[i]
      if (mid?.id) bestNodeKeys.add(`mid:${i + 1}:${mid.id}`)
    }

    const bestEdgeKeys = new Set()
    {
      const chain = bestMids.filter(Boolean)
      let from = guardKey
      for (let i = 0; i < chain.length; i++) {
        const midKey = `mid:${i + 1}:${chain[i].id}`
        bestEdgeKeys.add(edgeKey(from, midKey))
        from = midKey
      }
      bestEdgeKeys.add(edgeKey(from, exitKey))
    }

    const edges = Array.from(edgeMap.values()).map(e => ({ ...e, best: bestEdgeKeys.has(e.key) }))

    return {
      levels: levels.map(m => Array.from(m.values())),
      edges,
      bestNodeKeys,
      bestConfidence
    }
  }

  const ReconstructedPathGraph = ({ data }) => {
    const model = useMemo(() => buildReconstructedGraphModel(data, data?.flow_id || ''), [data])
    const containerRef = useRef(null)
    const nodeElsRef = useRef(new Map())
    const [lines, setLines] = useState([])

    useLayoutEffect(() => {
      if (!model) return
      const compute = () => {
        const container = containerRef.current
        if (!container) return
        const crect = container.getBoundingClientRect()
        const segs = []
        for (const e of model.edges) {
          const fromEl = nodeElsRef.current.get(e.from)
          const toEl = nodeElsRef.current.get(e.to)
          if (!fromEl || !toEl) continue
          const a = fromEl.getBoundingClientRect()
          const b = toEl.getBoundingClientRect()
          const x1 = a.left + a.width / 2 - crect.left
          const y1 = a.top + a.height - crect.top
          const x2 = b.left + b.width / 2 - crect.left
          const y2 = b.top - crect.top
          segs.push({ ...e, x1, y1, x2, y2 })
        }
        setLines(segs)
      }
      compute()
      window.addEventListener('resize', compute)
      return () => window.removeEventListener('resize', compute)
    }, [model])

    if (!model) {
      return <div style={{ color: '#666' }}>No reconstructed paths above 50% confidence for this flow.</div>
    }

    const renderNode = (entry) => {
      const node = entry.node
      const best = model.bestNodeKeys.has(entry.key)
      const cls = `recon-node ${entry.type} ${best ? 'best' : ''}`
      const title = entry.type === 'guard' ? 'Guard' : entry.type === 'exit' ? 'Exit' : `Middle ${entry.level}`
      return (
        <div
          key={entry.key}
          ref={(el) => {
            if (el) nodeElsRef.current.set(entry.key, el)
            else nodeElsRef.current.delete(entry.key)
          }}
          className={cls}
        >
          <div className="recon-node-title">{title}</div>
          <div className="recon-node-body">
            <div className="recon-node-name">{node?.nickname || node?.id?.substring(0, 8) || title}</div>
            {node?.id && <div className="recon-node-id">{node.id.substring(0, 16)}…</div>}
            <div className="recon-node-meta">
              {node?.ip_address ? node.ip_address : 'IP N/A'}{node?.country ? ` · ${node.country}` : ''}
            </div>
          </div>
        </div>
      )
    }

    return (
      <div className="recon-graph" ref={containerRef}>
        <svg className="recon-graph-lines">
          {lines.map((l) => (
            <line
              key={l.key}
              x1={l.x1}
              y1={l.y1}
              x2={l.x2}
              y2={l.y2}
              className={l.best ? 'best' : ''}
            />
          ))}
        </svg>
        <div className="recon-graph-levels">
          {model.levels.map((nodes, idx) => (
            <div key={idx} className="recon-level">
              {nodes.map(renderNode)}
            </div>
          ))}
        </div>
        {typeof model.bestConfidence === 'number' && (
          <div className="recon-graph-footer">
            Highlighted path confidence: {(model.bestConfidence * 100).toFixed(2)}%
          </div>
        )}
      </div>
    )
  }

  const IPCard = ({ title, ipInfo, fallbackIp, subtitle }) => {
    const ip = ipInfo?.ip || fallbackIp || null
    const geo = ipInfo?.geo || null
    const locParts = [geo?.city, geo?.region, geo?.country].filter(Boolean)
    const loc = locParts.length ? locParts.join(', ') : null
    const asn = ipInfo?.asn
    const asName = ipInfo?.as_name
    const coords = (geo?.latitude != null && geo?.longitude != null) ? `${geo.latitude.toFixed(4)}, ${geo.longitude.toFixed(4)}` : null
    const tz = geo?.timezone || null
    const type = ipInfo?.type || null
    const locationVal = loc || (geo?.country_code ? geo.country_code : null)
    const ispVal = asn || asName ? `${asn ? `AS${asn}` : ''}${asn && asName ? ' · ' : ''}${asName || ''}` : null
    const reasons = []
    const isPublic = type === 'public' || (type == null && ipInfo != null)
    if (!ip) {
      reasons.push('IP not available for this field (not inferred from capture).')
    }
    if (!type) {
      reasons.push('Type is unavailable because the server could not classify this IP.')
    }
    if (!locationVal) {
      if (!ip) reasons.push('Location is unavailable because no IP is present.')
      else if (type && type !== 'public') reasons.push('Location is unavailable for non-public IPs.')
      else reasons.push('Location is unavailable because GeoIP data is not configured on the server.')
    }
    if (!ispVal) {
      if (!ip) reasons.push('ISP/ASN is unavailable because no IP is present.')
      else if (type && type !== 'public') reasons.push('ISP/ASN is unavailable for non-public IPs.')
      else reasons.push('ISP/ASN is unavailable because ASN data is not configured on the server.')
    }
    if (!tz) {
      if (!ip) reasons.push('Timezone is unavailable because no IP is present.')
      else if (type && type !== 'public') reasons.push('Timezone is unavailable for non-public IPs.')
      else reasons.push('Timezone is unavailable because GeoIP data is not configured on the server.')
    }
    if (!coords) {
      if (!ip) reasons.push('Coords are unavailable because no IP is present.')
      else if (type && type !== 'public') reasons.push('Coords are unavailable for non-public IPs.')
      else reasons.push('Coords are unavailable because GeoIP data is not configured on the server.')
    }

    return (
      <div className="ip-card">
        <div className="ip-card-title">{title}</div>
        {subtitle && <div className="ip-card-sub">{subtitle}</div>}
        <div className="ip-card-row">
          <div className="ip-card-k">IP</div>
          <div className="ip-card-v">{ip || 'N/A'}</div>
        </div>
        <div className="ip-card-row">
          <div className="ip-card-k">Type</div>
          <div className="ip-card-v">{type || 'N/A'}</div>
        </div>
        <div className="ip-card-row">
          <div className="ip-card-k">Location</div>
          <div className="ip-card-v">{locationVal || 'N/A'}</div>
        </div>
        <div className="ip-card-row">
          <div className="ip-card-k">ISP / ASN</div>
          <div className="ip-card-v">
            {ispVal || 'N/A'}
          </div>
        </div>
        <div className="ip-card-row">
          <div className="ip-card-k">Timezone</div>
          <div className="ip-card-v">{tz || 'N/A'}</div>
        </div>
        <div className="ip-card-row">
          <div className="ip-card-k">Coords</div>
          <div className="ip-card-v">{coords || 'N/A'}</div>
        </div>
        {reasons.length > 0 && (
          <div className="ip-card-note">
            {reasons.slice(0, 4).map((r, idx) => (
              <div key={idx}>{r}</div>
            ))}
            {reasons.length > 4 && <div>…</div>}
            {isPublic && ipInfo && !geo && <div>GeoIP fields require `GEOIP_CITY_DB_PATH` on the server.</div>}
          </div>
        )}
      </div>
    )
  }

  const MiddleCandidates = ({ data }) => {
    const likely = Array.isArray(data?.middle_candidates?.likely) ? data.middle_candidates.likely : []
    const unlikely = Array.isArray(data?.middle_candidates?.unlikely) ? data.middle_candidates.unlikely : []
    const all = likely.length + unlikely.length
    if (all === 0) {
      return (
        <div style={{ marginTop: 10, color: '#666' }}>
          No middle candidates were produced for this flow. This happens when no alternative branches are available.
        </div>
      )
    }
    const renderOne = (c, idx) => {
      const m = c?.middle
      if (!m) return null
      const name = m.nickname || m.id?.substring(0, 8) || 'Middle'
      const id = m.id ? `${m.id.substring(0, 16)}…` : null
      const conf = typeof c?.confidence === 'number' ? c.confidence : null
      const mconf = typeof c?.middle_confidence === 'number' ? c.middle_confidence : null
      return (
        <div className="mc-row" key={(m.id || idx) + ':' + idx}>
          <div className="mc-main">
            <div className="mc-name">{name}</div>
            <div className="mc-meta">
              {id ? id : ''}
              {m.ip_address ? `${id ? ' · ' : ''}${m.ip_address}` : ''}
              {m.country ? ` · ${m.country}` : ''}
            </div>
          </div>
          <div className="mc-score">
            {conf != null ? `${(conf * 100).toFixed(2)}%` : 'N/A'}
            {mconf != null ? <span className="mc-subscore">middle {(mconf * 100).toFixed(0)}%</span> : null}
          </div>
        </div>
      )
    }
    return (
      <div className="mc-wrap">
        <div className="mc-title">Middle candidates (ranked)</div>
        <div className="mc-subtitle">Confidence reflects branch confidence; Tor circuits typically have one middle hop.</div>
        <div className="mc-grid">
          <div className="mc-col">
            <div className="mc-col-title">Likely (≥ 50%)</div>
            <div className="mc-list">
              {(likely.length ? likely : []).slice(0, 10).map(renderOne)}
              {likely.length === 0 && <div className="mc-empty">None</div>}
            </div>
          </div>
          <div className="mc-col">
            <div className="mc-col-title">Other (&lt; 50%)</div>
            <div className="mc-list">
              {(unlikely.length ? unlikely : []).slice(0, 10).map(renderOne)}
              {unlikely.length === 0 && <div className="mc-empty">None</div>}
            </div>
          </div>
        </div>
      </div>
    )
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
  useEffect(() => {
    if (selectedResult && pathSectionRef.current) {
      pathSectionRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [selectedResult])

  const fetchData = async () => {
    setLoading(true)
    try {
      const resKey = flowQuery ? `analysis:list:${flowQuery}` : `analysis:list:limit:100`
      const resEt = etagRef.current.get(resKey)
      const resultsRes = await Promise.all([
        axios.get(`${API_BASE}/analysis-results`, {
          params: flowQuery ? { flow_id: flowQuery } : { limit: 100 },
          headers: resEt ? { 'Cache-Control': 'no-cache', 'If-None-Match': resEt.etag, 'If-Modified-Since': resEt.lastModified || '' } : { 'Cache-Control': 'no-cache' },
          validateStatus: s => (s >= 200 && s < 300) || s === 304
        })
      ])
      const rr = resultsRes[0]
      if (rr.status !== 304) {
        setResults(rr.data.results)
        const etag = rr.headers?.etag
        const lastModified = rr.headers?.['last-modified']
        if (etag) {
          etagRef.current.set(resKey, { etag, lastModified })
        }
      }
      let topResult = null
      if (flowQuery && rr.status !== 304 && rr.data.results && rr.data.results.length > 0) {
        topResult = rr.data.results[0]
        await viewPath(flowQuery)
      }
      const guardsKey = `guards:list:10`
      const exitsKey = `exits:list:10`
      const guardsEt = etagRef.current.get(guardsKey)
      const exitsEt = etagRef.current.get(exitsKey)
      const hasExit = !!topResult?.exit_fingerprint
      const hasGuard = !!topResult?.guard_fingerprint
      const exitStrong = hasExit && (((topResult?.exit_match_score ?? 0) >= 0.75) || ((topResult?.path_confidence ?? 0) >= 0.85))
      const guardStrong = hasGuard && ((topResult?.guard_confidence ?? 0) >= 0.5)
      const needGuards = exitStrong || (!exitStrong && !guardStrong)
      const needExits = guardStrong || (!exitStrong && !guardStrong)
      const requests = []
      if (needGuards) {
        requests.push(
          axios.get(`${API_BASE}/guard-estimates`, {
            params: { limit: 10 },
            headers: guardsEt ? { 'Cache-Control': 'no-cache', 'If-None-Match': guardsEt.etag, 'If-Modified-Since': guardsEt.lastModified || '' } : { 'Cache-Control': 'no-cache' },
            validateStatus: s => (s >= 200 && s < 300) || s === 304
          }).then(res => ({ tag: 'guards', res }))
        )
      }
      if (needExits) {
        requests.push(
          axios.get(`${API_BASE}/exit-estimates`, {
            params: { limit: 10 },
            headers: exitsEt ? { 'Cache-Control': 'no-cache', 'If-None-Match': exitsEt.etag, 'If-Modified-Since': exitsEt.lastModified || '' } : { 'Cache-Control': 'no-cache' },
            validateStatus: s => (s >= 200 && s < 300) || s === 304
          }).then(res => ({ tag: 'exits', res }))
        )
      }
      const responses = await Promise.all(requests)
      for (const { tag, res } of responses) {
        if (tag === 'guards') {
          if (res.status !== 304) {
            setGuards(res.data.guards)
            const etag = res.headers?.etag
            const lastModified = res.headers?.['last-modified']
            if (etag) {
              etagRef.current.set(guardsKey, { etag, lastModified })
            }
          }
        } else if (tag === 'exits') {
          if (res.status !== 304) {
            setExits(res.data.exits)
            const etag = res.headers?.etag
            const lastModified = res.headers?.['last-modified']
            if (etag) {
              etagRef.current.set(exitsKey, { etag, lastModified })
            }
          }
        }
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
      setPathError(null)
      const key = `path:${flowId}`
      const et = etagRef.current.get(key)
      const headers = et ? { 'Cache-Control': 'no-cache', 'If-None-Match': et.etag, 'If-Modified-Since': et.lastModified || '' } : { 'Cache-Control': 'no-cache' }
      const response = await axios.get(`${API_BASE}/reconstruct-path/${flowId}`, {
        headers,
        validateStatus: s => (s >= 200 && s < 300) || s === 304
      })
      if (response.status === 304) {
        const cached = etagRef.current.get(key)
        if (cached?.data) {
          setSelectedResult(cached.data)
        } else {
          setPathError('Path not available for this flow')
        }
        return
      }
      const data = response.data
      if (data && data.path) {
        setSelectedResult(data)
        const etag = response.headers?.etag
        const lastModified = response.headers?.['last-modified']
        if (etag) {
          etagRef.current.set(key, { etag, lastModified, data })
        }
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

  const confidenceData = results.slice().reverse().map(r => ({
    flow: r.flow_id.substring(0, 8),
    confidence: (r.path_confidence || 0) * 100,
    guard_confidence: (r.guard_confidence || 0) * 100
  }))

  const guardProbData = guards.map(g => ({
    name: g.nickname || g.fingerprint.substring(0, 8),
    probability: (g.posterior_probability || 0) * 100
  }))
  const exitScoreData = exits.map(e => ({
    name: e.nickname || e.fingerprint.substring(0, 8),
    probability: (e.score || 0) * 100
  }))
  const avgConfidence = confidenceData.length
    ? confidenceData.reduce((sum, d) => sum + (isNaN(d.confidence) ? 0 : d.confidence), 0) / confidenceData.length
    : 0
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

        {guards.length > 0 && (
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
        )}

        <div className="card">
          <h2>Confidence Evolution</h2>
          <div style={{ marginBottom: 8, color: '#666' }}>
            Confidence reflects how strongly we believe the reconstructed path matches the observed flow.
          </div>
          {chartsReady && Recharts ? (
          <Recharts.ResponsiveContainer width="100%" height={340}>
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
                <linearGradient id="areaConf" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3498db" stopOpacity={0.2}/>
                  <stop offset="95%" stopColor="#3498db" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="areaGuard" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#e74c3c" stopOpacity={0.16}/>
                  <stop offset="95%" stopColor="#e74c3c" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <Recharts.CartesianGrid strokeDasharray="4 4" stroke="#eee" />
              <Recharts.XAxis dataKey="flow" tick={{ fill: '#666' }} />
              <Recharts.YAxis tick={{ fill: '#666' }} tickFormatter={(v) => `${v.toFixed(2)}%`} domain={[0, 100]} />
              <Recharts.Tooltip
                formatter={(value, name) => [`${Number(value).toFixed(2)}%`, name]}
                contentStyle={{ background: '#fff', border: '1px solid #ddd', borderRadius: 8, boxShadow: '0 6px 18px rgba(0,0,0,0.08)' }}
                labelStyle={{ color: '#333' }}
              />
              <Recharts.Legend verticalAlign="top" height={36} />
              <Recharts.ReferenceLine y={avgConfidence} stroke="#999" strokeDasharray="3 3" label={{ value: `Avg ${(avgConfidence).toFixed(2)}%`, position: 'right', fill: '#666' }} />
              <Recharts.ReferenceLine y={75} stroke="#95a5a6" strokeDasharray="4 4" label={{ value: '75%', position: 'right', fill: '#95a5a6' }} />
              <Recharts.ReferenceLine y={85} stroke="#7f8c8d" strokeDasharray="4 4" label={{ value: '85%', position: 'right', fill: '#7f8c8d' }} />
              <Recharts.Area type="monotone" dataKey="confidence" stroke="none" fill="url(#areaConf)" />
              <Recharts.Area type="monotone" dataKey="guard_confidence" stroke="none" fill="url(#areaGuard)" />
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
              <Recharts.Brush dataKey="flow" height={24} travellerWidth={12} />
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

        {(pathLoading || selectedResult || pathError) && (
          <div className="card" ref={pathSectionRef}>
            <h2>Reconstructed Path</h2>
            {pathLoading && <div className="loading">Loading path...</div>}
            {pathError && (
              <div className="error" style={{ padding: '10px', marginBottom: '10px' }}>
                {pathError}
              </div>
            )}
            {selectedResult && (
            <>
            <div className="path-confidence">
              <p><strong>Overall Confidence:</strong> {(selectedResult.confidence * 100).toFixed(4)}%</p>
            </div>
            <div className="path-confidence" style={{ marginTop: '12px', textAlign: 'left' }}>
              <div><strong>Probable Route (branches)</strong></div>
              <div style={{ marginTop: 10 }}>
                <ReconstructedPathGraph data={selectedResult} />
              </div>
              <div style={{ marginTop: 10, color: '#666' }}>
                A standard Tor circuit is 3 hops (guard → middle → exit), so seeing 1 middle hop is expected.
              </div>
              <MiddleCandidates data={selectedResult} />
            </div>
            {selectedResult.observed && (
              <div className="path-confidence" style={{ marginTop: '12px', textAlign: 'left' }}>
                <div><strong>Observed Connection</strong></div>
                <div style={{ marginTop: 8 }}>
                  <div>Inferred user IP: {selectedResult.observed.client_ip || 'N/A'}</div>
                  {!selectedResult.observed.client_ip && (
                    <div style={{ color: '#666', marginTop: 4 }}>
                      Reason: We only infer a client IP when one endpoint matches a known Tor relay IP; otherwise we can’t tell which side is the relay.
                    </div>
                  )}
                  {selectedResult.observed.client_ip && selectedResult.observed.client_ip_is_private !== null && selectedResult.observed.client_ip_is_private !== undefined && (
                    <div style={{ color: '#666' }}>
                      IP type: {selectedResult.observed.client_ip_is_private ? 'Private (LAN/NAT)' : 'Public'}
                      {typeof selectedResult.observed.client_ip_confidence === 'number' ? ` · Confidence ${(selectedResult.observed.client_ip_confidence * 100).toFixed(0)}%` : ''}
                    </div>
                  )}
                  {selectedResult.observed.client_ip_note && (
                    <div style={{ color: '#666', marginTop: 4 }}>
                      {selectedResult.observed.client_ip_note}
                    </div>
                  )}
                  <div>Observed first-hop IP: {selectedResult.observed.first_hop_ip || 'N/A'}</div>
                  {!selectedResult.observed.first_hop_ip && (
                    <div style={{ color: '#666', marginTop: 4 }}>
                      Reason: First-hop relay IP is only available when a flow endpoint matches a relay in our database.
                    </div>
                  )}
                  {selectedResult.observed.first_hop_relay && (
                    <div style={{ marginTop: 6, color: '#666' }}>
                      First-hop relay: {selectedResult.observed.first_hop_relay.nickname || selectedResult.observed.first_hop_relay.id.substring(0, 8)} ({selectedResult.observed.first_hop_relay.id.substring(0, 16)}…)
                    </div>
                  )}
                </div>
                <div className="ip-grid" style={{ marginTop: 12 }}>
                  <IPCard
                    title="Client IP"
                    ipInfo={selectedResult.observed.client_ip_info}
                    fallbackIp={selectedResult.observed.client_ip}
                  />
                  <IPCard
                    title="First-Hop Relay IP"
                    ipInfo={selectedResult.observed.first_hop_ip_info || selectedResult.observed.first_hop_relay?.ip_info}
                    fallbackIp={selectedResult.observed.first_hop_ip}
                    subtitle={selectedResult.observed.first_hop_relay?.nickname ? selectedResult.observed.first_hop_relay.nickname : null}
                  />
                  <IPCard
                    title="Flow Source IP"
                    ipInfo={selectedResult.observed.src_ip_info}
                    fallbackIp={selectedResult.observed.src_ip}
                  />
                  <IPCard
                    title="Flow Destination IP"
                    ipInfo={selectedResult.observed.dst_ip_info}
                    fallbackIp={selectedResult.observed.dst_ip}
                  />
                </div>
              </div>
            )}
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
                {chartsReady && Recharts ? (
                  <div style={{ marginTop: 12 }}>
                    <Recharts.ResponsiveContainer width="100%" height={240}>
                      <Recharts.BarChart data={[
                        { name: 'Exit', value: (selectedResult.reasoning.confidence_breakdown.exit_similarity || 0) * 100 },
                        { name: 'Guard', value: (selectedResult.reasoning.confidence_breakdown.guard_confidence || 0) * 100 },
                        { name: 'Device', value: (selectedResult.reasoning.confidence_breakdown.device_attribution_confidence || 0) * 100 }
                      ]}>
                        <Recharts.CartesianGrid strokeDasharray="3 3" />
                        <Recharts.XAxis dataKey="name" />
                        <Recharts.YAxis tickFormatter={(v) => `${Number(v).toFixed(2)}%`} />
                        <Recharts.Tooltip formatter={(value) => `${Number(value).toFixed(2)}%`} />
                        <Recharts.Bar dataKey="value" fill="#8e44ad" name="Contribution %" />
                      </Recharts.BarChart>
                    </Recharts.ResponsiveContainer>
                  </div>
                ) : null}
                {Array.isArray(selectedResult.reasoning.low_confidence_reasons) && selectedResult.reasoning.low_confidence_reasons.length > 0 && (
                  <div style={{marginTop: '10px'}}>
                    <div><strong>Confidence Breakdown Reasons</strong></div>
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
        {exits.length > 0 && (
          <div className="card">
            <h2>Exit Probability Estimates</h2>
            <div style={{ marginBottom: 8, color: '#666' }}>
              These are the top exit nodes ranked by aggregated confidence from analysis results.
              Score blends exit match and overall path confidence; supporting flows shows contributing flows count.
            </div>
            <table className="table">
              <thead>
                <tr>
                  <th>Exit Fingerprint</th>
                  <th>Nickname</th>
                  <th>IP Address</th>
                  <th>Score</th>
                  <th>Avg Exit Match</th>
                  <th>Avg Path Confidence</th>
                  <th>Supporting Flows</th>
                </tr>
              </thead>
              <tbody>
                {exits.map(exit => (
                  <tr key={exit.fingerprint}>
                    <td>{exit.fingerprint.substring(0, 16)}...</td>
                    <td>{exit.nickname || 'N/A'}</td>
                    <td>{exit.ip_address}</td>
                    <td>{(exit.score * 100).toFixed(2)}%</td>
                    <td>{(exit.avg_exit_match * 100).toFixed(2)}%</td>
                    <td>{(exit.avg_path_confidence * 100).toFixed(2)}%</td>
                    <td>{exit.supporting_flows}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

export default AnalysisResults

