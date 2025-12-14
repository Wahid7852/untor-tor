import { useState, useEffect, useRef } from 'react'
import axios from 'axios'
import * as d3 from 'd3'
import './TorMap.css'

const API_BASE = '/api/v1'

function TorMap() {
  const [relays, setRelays] = useState([])
  const [links, setLinks] = useState([])
  const [loading, setLoading] = useState(true)
  const [isRefreshing, setIsRefreshing] = useState(false)
  const svgRef = useRef()
  const [selectedType, setSelectedType] = useState('all')
  const [search, setSearch] = useState('')
  const [selectedCountry, setSelectedCountry] = useState('')
  const [selectedTier, setSelectedTier] = useState('')
  const [countries, setCountries] = useState([])
  const [maxNodes, setMaxNodes] = useState(() => {
    const v = Number(localStorage.getItem('tor_map_max_nodes'))
    return Number.isFinite(v) && v > 0 ? v : 200
  })
  const [spacing, setSpacing] = useState(() => {
    const v = Number(localStorage.getItem('tor_map_spacing'))
    return Number.isFinite(v) && v > 0 ? v : 1.8
  })
  // Layout knobs (not exposed in UI)
  const [chargeStrength] = useState(-100)
  const [showLabels, setShowLabels] = useState(false)
  const [totalCounts, setTotalCounts] = useState({ total: 0, guard: 0, exit: 0, middle: 0 })
  const cacheRef = useRef(new Map())
  const [fastMode, setFastMode] = useState(() => {
    const v = localStorage.getItem('tor_map_fast_mode')
    return v ? v === 'true' : false
  })
  const CACHE_TTL_MS = fastMode ? 300000 : 80000
  const etagRef = useRef(new Map())
  const abortRef = useRef(null)

  useEffect(() => {
    const t = setTimeout(() => {
      fetchRelays()
    }, 250)
    return () => clearTimeout(t)
  }, [selectedType, search, maxNodes, selectedCountry, selectedTier, fastMode])
  useEffect(() => {
    if (fastMode) {
      setMaxNodes(m => {
        const capped = Math.min(m, 250)
        localStorage.setItem('tor_map_max_nodes', String(capped))
        return capped
      })
    }
  }, [fastMode])

  useEffect(() => {
    const loadCountries = async () => {
      try {
        const response = await axios.get(`${API_BASE}/relay-countries`, { validateStatus: s => (s >= 200 && s < 300) || s === 304 })
        if (response.data && Array.isArray(response.data.countries)) {
          setCountries(response.data.countries)
        }
      } catch {}
    }
    loadCountries()
  }, [])

  useEffect(() => {
    if (relays.length > 0) {
      drawMap()
    }
  }, [relays, showLabels, spacing])

  const fetchRelays = async () => {
    if (abortRef.current) {
      try { abortRef.current.abort() } catch {}
    }
    abortRef.current = new AbortController()
    setLoading(true)
    setIsRefreshing(true)
    try {
      const cacheKey = JSON.stringify({ maxNodes, selectedType, q: (search || '').trim(), country: selectedCountry || '', tier: selectedTier || '', fast: fastMode })
      const now = Date.now()
      const cached = cacheRef.current.get(cacheKey)
      if (cached && (now - cached.timestamp) < CACHE_TTL_MS) {
        const { nodes, edges, totals } = cached.data
        setTotalCounts(totals)
        setRelays(nodes)
        setLinks(edges)
        setLoading(false)
        setIsRefreshing(false)
        return
      }
      // Try to get map data first (includes all relays)
      try {
        const params = { max_nodes: maxNodes }
        if (selectedType && selectedType !== 'all') params.type = selectedType
        if (search && search.trim()) params.q = search.trim()
        if (selectedCountry) params.country = selectedCountry
        if (selectedTier) params.tier = selectedTier
        const et = etagRef.current.get(`map:${JSON.stringify(params)}`)
        const mapResponse = await axios.get(`${API_BASE}/relays/map`, { 
          params,
          headers: et ? { 'If-None-Match': et.etag, 'If-Modified-Since': et.lastModified || '' } : undefined,
          signal: abortRef.current.signal,
          validateStatus: (s) => (s >= 200 && s < 300) || s === 304
        })
        if (mapResponse.data) {
          // Check if we have nodes
          if (mapResponse.data.nodes && mapResponse.data.nodes.length > 0) {
            // Convert map nodes to relay format
            const relayData = mapResponse.data.nodes.map(node => ({
              id: node.id,
              nickname: node.label,
              ip_address: node.ip,
              is_guard: node.type === 'guard',
              is_exit: node.type === 'exit',
              bandwidth: node.bandwidth || 1000,
              country: node.country || 'Unknown',
              confidence: node.confidence !== undefined ? node.confidence : 0.7
            }))
            
            const total = relayData.length
            const guards = relayData.filter(r => r.is_guard).length
            const exits = relayData.filter(r => r.is_exit).length
            const middle = total - guards - exits
            setTotalCounts({ total, guard: guards, exit: exits, middle })

            const filtered = applyClientFilters(relayData)
            const idSet = new Set(filtered.map(n => n.id))
            const edgeData = Array.isArray(mapResponse.data.edges) ? mapResponse.data.edges.filter(e => idSet.has(e.source) && idSet.has(e.target)) : []
            setRelays(filtered)
            setLinks(edgeData)
            setLoading(false)
            setIsRefreshing(false)
            cacheRef.current.set(cacheKey, {
              timestamp: Date.now(),
              data: {
                nodes: filtered,
                edges: edgeData,
                totals: { total, guard: guards, exit: exits, middle }
              }
            })
            etagRef.current.set(`map:${JSON.stringify(params)}`, {
              etag: mapResponse.headers?.etag,
              lastModified: mapResponse.headers?.['last-modified']
            })
            if (cacheRef.current.size > 20) {
              const firstKey = cacheRef.current.keys().next().value
              cacheRef.current.delete(firstKey)
            }
            return
          } else if (mapResponse.status === 304) {
            const cached2 = cacheRef.current.get(cacheKey)
            if (cached2) {
              const { nodes, edges, totals } = cached2.data
              setTotalCounts(totals)
              setRelays(nodes)
              setLinks(edges)
              setLoading(false)
              setIsRefreshing(false)
              return
            }
          } else if (mapResponse.data.message) {
            // Show message if no relays found
            console.warn(mapResponse.data.message)
            setRelays([])
            setLinks([])
            setLoading(false)
            return
          }
        }
      } catch (mapError) {
        console.log('Map endpoint failed, trying regular relays endpoint:', mapError)
      }
      
      // Fallback to regular relays endpoint
      const params = { limit: maxNodes }
      if (selectedType === 'exit') params.is_exit = true
      if (selectedType === 'guard') params.is_guard = true

      const et2 = etagRef.current.get(`relays:${JSON.stringify(params)}`)
      const response = await axios.get(`${API_BASE}/relays`, { 
        params,
        headers: et2 ? { 'If-None-Match': et2.etag, 'If-Modified-Since': et2.lastModified || '' } : undefined,
        signal: abortRef.current.signal,
        validateStatus: (s) => (s >= 200 && s < 300) || s === 304
      })
      const relayData = response.status === 304 
        ? (cacheRef.current.get(cacheKey)?.data?.nodes || [])
        : (response.data.relays || [])
      const total = relayData.length
      const guards = relayData.filter(r => r.is_guard).length
      const exits = relayData.filter(r => r.is_exit).length
      const middle = total - guards - exits
      setTotalCounts({ total, guard: guards, exit: exits, middle })

      const filtered = applyClientFilters(relayData)
      setRelays(filtered)
      cacheRef.current.set(cacheKey, {
        timestamp: Date.now(),
        data: {
          nodes: filtered,
          edges: [],
          totals: { total, guard: guards, exit: exits, middle }
        }
      })
      etagRef.current.set(`relays:${JSON.stringify(params)}`, {
        etag: response.headers?.etag,
        lastModified: response.headers?.['last-modified']
      })
      if (cacheRef.current.size > 20) {
        const firstKey = cacheRef.current.keys().next().value
        cacheRef.current.delete(firstKey)
      }
    } catch (error) {
      console.error('Error fetching relays:', error)
      setRelays([])
    } finally {
      setLoading(false)
      setIsRefreshing(false)
    }
  }

  const applyClientFilters = (data) => {
    let filtered = [...data]
    if (selectedType === 'exit') filtered = filtered.filter(r => r.is_exit)
    if (selectedType === 'guard') filtered = filtered.filter(r => r.is_guard)
    if (search.trim()) {
      const term = search.toLowerCase()
      filtered = filtered.filter(r =>
        (r.nickname && r.nickname.toLowerCase().includes(term)) ||
        (r.ip_address && r.ip_address.toLowerCase().includes(term)) ||
        (r.id && r.id.toLowerCase().includes(term))
      )
    }
    // sort by bandwidth desc, fallback id
    filtered.sort((a, b) => (b.bandwidth || 0) - (a.bandwidth || 0))
    return filtered.slice(0, maxNodes)
  }

  const drawMap = () => {
    if (!svgRef.current) return
    const large = fastMode || relays.length > 400

    const container = svgRef.current.parentElement
    const width = container ? container.clientWidth : 1200
    const height = 720
    const margin = { top: 20, right: 20, bottom: 20, left: 20 }

    // Clear previous
    d3.select(svgRef.current).selectAll('*').remove()

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    const gRoot = svg.append('g')
    const g = gRoot.append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`)

    // Zoom & pan
    const zoom = d3.zoom()
      .scaleExtent([0.4, 5])
      .on('zoom', (event) => {
        gRoot.attr('transform', event.transform)
      })
    svg.call(zoom)

    // Create force simulation (tuned for large graphs)
    const simulation = d3.forceSimulation(relays)
      .alphaMin(fastMode ? 0.05 : 0.03)
      .alphaDecay(fastMode ? 0.2 : 0.12)
      .velocityDecay(fastMode ? 0.6 : 0.5)
      .force('charge', d3.forceManyBody().strength(large ? -30 : chargeStrength))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius(d => {
        const base = Math.sqrt((d.bandwidth || 1000) / 1000) * 5.0
        const r = Math.max(7, Math.min(base, 30))
        return (large ? r * 0.85 * spacing : r * 1.05 * spacing)
      }))
      .force('x', d3.forceX(width / 2).strength(large ? 0.06 : 0.045))
      .force('y', d3.forceY(height / 2).strength(large ? 0.06 : 0.045))
    if (!large && links.length <= 800) {
      simulation.force('link', d3.forceLink(links).id(d => d.id).distance(24).strength(d => (d.confidence || 0.7) * 0.4))
    }
    if (fastMode) {
      setTimeout(() => {
        try { simulation.stop() } catch {}
      }, 1800)
    }

    // Color scale
    const colorScale = d3.scaleOrdinal()
      .domain(['guard', 'exit', 'middle'])
      .range(['#3498db', '#e74c3c', '#27ae60'])

    const linkColor = d3.scaleOrdinal()
      .domain(['family', 'analysis'])
      .range(['#7f8c8d', '#6c8efb'])

    const link = (!large && links.length <= 800) ? g.append('g')
      .attr('stroke-linecap', 'round')
      .selectAll('line')
      .data(links)
      .enter()
      .append('line')
      .attr('stroke', d => linkColor(d.type || 'analysis'))
      .attr('stroke-width', d => 0.8 + ((d.confidence || 0.6) * 2.2))
      .attr('opacity', 0.5) : null

    // Create nodes
    const node = g.append('g')
      .selectAll('circle')
      .data(relays)
      .enter()
      .append('circle')
      .attr('r', d => {
        const base = Math.sqrt((d.bandwidth || 1000) / 1000) * 5.0
        return Math.max(7, Math.min(base, 30))
      })
      .attr('fill', d => {
        if (d.is_guard) return colorScale('guard')
        if (d.is_exit) return colorScale('exit')
        return colorScale('middle')
      })
      .attr('stroke', '#fff')
      .attr('stroke-width', d => 1.5 + ((d.confidence || 0.7) * 1.5))
      .call(drag(simulation))

    // Add labels (toggle)
    let label = null
    if (showLabels) {
      label = g.append('g')
        .selectAll('text')
        .data(relays)
        .enter()
        .append('text')
        .text(d => d.nickname || d.id.substring(0, 8))
        .attr('font-size', 10)
        .attr('dx', 8)
        .attr('dy', 4)
        .attr('opacity', 1)
    }

    // Tooltip
    d3.select('body').selectAll('div.tooltip').remove()
    const tooltip = d3.select('body').append('div')
      .attr('class', 'tooltip')
      .style('opacity', 0)

    node.on('mouseover', function(event, d) {
      tooltip.transition().duration(200).style('opacity', .9)
      tooltip.html(`
        <strong>${d.nickname || d.id}</strong><br/>
        IP: ${d.ip_address}<br/>
        Type: ${d.is_guard ? 'Guard' : d.is_exit ? 'Exit' : 'Middle'}<br/>
        Bandwidth: ${(d.bandwidth || 0).toLocaleString()} B/s<br/>
        Country: ${d.country || 'Unknown'}<br/>
        Confidence: ${((d.confidence || 0.7) * 100).toFixed(1)}%
      `)
        .style('left', (event.pageX + 10) + 'px')
        .style('top', (event.pageY - 28) + 'px')
    })

    node.on('mouseout', function() {
      tooltip.transition().duration(500).style('opacity', 0)
    })

    // Update positions on tick
    let tickCount = 0
    simulation.on('tick', () => {
      tickCount++
      if (large && tickCount % 2 !== 0) return
      link
        && link.attr('x1', d => d.source.x)
               .attr('y1', d => d.source.y)
               .attr('x2', d => d.target.x)
               .attr('y2', d => d.target.y)

      node
        .attr('cx', d => d.x)
        .attr('cy', d => d.y)

      if (label) {
        label
          .attr('x', d => d.x)
          .attr('y', d => d.y)
      }
    })
  }

  const drag = (simulation) => {
    function dragstarted(event) {
      if (!event.active) simulation.alphaTarget(0.3).restart()
      event.subject.fx = event.subject.x
      event.subject.fy = event.subject.y
    }

    function dragged(event) {
      event.subject.fx = event.x
      event.subject.fy = event.y
    }

    function dragended(event) {
      if (!event.active) simulation.alphaTarget(0)
      event.subject.fx = null
      event.subject.fy = null
    }

    return d3.drag()
      .on('start', dragstarted)
      .on('drag', dragged)
      .on('end', dragended)
  }

  return (
    <div className="tor-map">
      <div className="container">
        <h1>Tor Network Map</h1>
        <p className="subtitle">Explore Tor relays with filters, search, and zoom/pan.</p>

        {relays.length === 0 && !loading && (
          <div className="card" style={{ marginBottom: '20px', padding: '20px', backgroundColor: '#fff3cd', border: '1px solid #ffc107' }}>
            <h3>No Relays Found</h3>
            <p>No Tor relays are currently loaded in the database.</p>
            <p>To load Tor network data:</p>
            <ol>
              <li>Go to the Dashboard</li>
              <li>Click "Refresh Tor Data" button</li>
              <li>Wait for the data to load (this may take a minute)</li>
              <li>Return to this page and click "Refresh"</li>
            </ol>
            <button className="btn btn-primary" onClick={fetchRelays} style={{ marginTop: '10px' }}>
              Refresh Now
            </button>
          </div>
        )}

        <div className="card">
          <div className="map-controls">
            <div className="control-group">
              <label>
                Filter by type
                <select value={selectedType} onChange={(e) => setSelectedType(e.target.value)}>
                  <option value="all">All Relays</option>
                  <option value="guard">Guards Only</option>
                  <option value="exit">Exits Only</option>
                </select>
              </label>
              <label>
                Search (name/IP/fingerprint)
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="e.g. guard, 1.2.3.4, fingerprint"
                />
              </label>
              <label>
                Country
                <select value={selectedCountry} onChange={(e) => setSelectedCountry(e.target.value)}>
                  <option value="">All</option>
                  {countries.slice(0, 30).map(c => (
                    <option key={c.code} value={c.code}>{c.code} ({c.count})</option>
                  ))}
                </select>
              </label>
              <label>
                Bandwidth tier
                <select value={selectedTier} onChange={(e) => setSelectedTier(e.target.value)}>
                  <option value="">None</option>
                  <option value="top100">Top 100</option>
                  <option value="top200">Top 200</option>
                  <option value="top300">Top 300</option>
                </select>
              </label>
              <label>
                Max nodes: {maxNodes}
                <input
                  type="range"
                  min="50"
                  max="1000"
                  step="50"
                  value={maxNodes}
                  onChange={(e) => {
                    const v = Number(e.target.value)
                    setMaxNodes(v)
                    localStorage.setItem('tor_map_max_nodes', String(v))
                  }}
                />
              </label>
              <label>
                Spacing: {spacing.toFixed(2)}
                <input
                  type="range"
                  min="0.8"
                  max="2.0"
                  step="0.05"
                  value={spacing}
                  onChange={(e) => {
                    const v = Number(e.target.value)
                    setSpacing(v)
                    localStorage.setItem('tor_map_spacing', String(v))
                  }}
                />
              </label>
            </div>
            <div className="control-group">
              <label className="checkbox inline">
                <input
                  type="checkbox"
                  checked={showLabels}
                  onChange={(e) => setShowLabels(e.target.checked)}
                />
                Show labels
              </label>
              <label className="checkbox inline" style={{ marginLeft: 12 }}>
                <input
                  type="checkbox"
                  checked={fastMode}
                  onChange={(e) => {
                    const v = e.target.checked
                    setFastMode(v)
                    localStorage.setItem('tor_map_fast_mode', String(v))
                  }}
                />
                Fast mode
              </label>
              <button className="btn btn-primary" onClick={fetchRelays} disabled={isRefreshing}>
                {isRefreshing ? 'Refreshing…' : 'Refresh'}
              </button>
            </div>
          </div>

          <div className="map-legend">
            <div className="legend-item">
              <span className="legend-color" style={{ backgroundColor: '#3498db' }}></span>
              <span>Guard Nodes</span>
            </div>
            <div className="legend-item">
              <span className="legend-color" style={{ backgroundColor: '#e74c3c' }}></span>
              <span>Exit Nodes</span>
            </div>
            <div className="legend-item">
              <span className="legend-color" style={{ backgroundColor: '#27ae60' }}></span>
              <span>Middle Nodes</span>
            </div>
          </div>

          <div className="map-container">
            <svg ref={svgRef}></svg>
            {loading && (
              <div className="map-loading">
                <div className="map-loading-card">
                  <div className="spinner" style={{ width: 22, height: 22, borderWidth: 3 }} />
                  <div className="map-loading-message">
                    Loading Tor network map…
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="map-stats">
            <div>
              <div className="stat-label">Visible</div>
              <div className="stat-value">{relays.length}</div>
            </div>
            <div>
              <div className="stat-label">Guards</div>
              <div className="stat-value">{relays.filter(r => r.is_guard).length}</div>
            </div>
            <div>
              <div className="stat-label">Exits</div>
              <div className="stat-value">{relays.filter(r => r.is_exit).length}</div>
            </div>
            <div>
              <div className="stat-label">Middle</div>
              <div className="stat-value">{relays.filter(r => !r.is_guard && !r.is_exit).length}</div>
            </div>
            <div className="stat-divider" />
            <div>
              <div className="stat-label muted">Total (all)</div>
              <div className="stat-value muted">{totalCounts.total}</div>
            </div>
            <div>
              <div className="stat-label muted">Guards (all)</div>
              <div className="stat-value muted">{totalCounts.guard}</div>
            </div>
            <div>
              <div className="stat-label muted">Exits (all)</div>
              <div className="stat-value muted">{totalCounts.exit}</div>
            </div>
            <div>
              <div className="stat-label muted">Middle (all)</div>
              <div className="stat-value muted">{totalCounts.middle}</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default TorMap

