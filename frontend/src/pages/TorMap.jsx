import React, { useState, useEffect, useRef } from 'react'
import axios from 'axios'
import * as d3 from 'd3'
import './TorMap.css'

const API_BASE = '/api/v1'

function TorMap() {
  const [relays, setRelays] = useState([])
  const [loading, setLoading] = useState(true)
  const svgRef = useRef()
  const [selectedType, setSelectedType] = useState('all')

  useEffect(() => {
    fetchRelays()
  }, [selectedType])

  useEffect(() => {
    if (relays.length > 0) {
      drawMap()
    }
  }, [relays])

  const fetchRelays = async () => {
    setLoading(true)
    try {
      // Try to get map data first (includes all relays)
      try {
        const mapResponse = await axios.get(`${API_BASE}/relays/map`)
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
              country: node.country || 'Unknown'
            }))
            
            // Filter by selected type
            let filtered = relayData
            if (selectedType === 'exit') {
              filtered = relayData.filter(r => r.is_exit)
            } else if (selectedType === 'guard') {
              filtered = relayData.filter(r => r.is_guard)
            }
            
            setRelays(filtered)
            setLoading(false)
            return
          } else if (mapResponse.data.message) {
            // Show message if no relays found
            console.warn(mapResponse.data.message)
            setRelays([])
            setLoading(false)
            return
          }
        }
      } catch (mapError) {
        console.log('Map endpoint failed, trying regular relays endpoint:', mapError)
      }
      
      // Fallback to regular relays endpoint
      const params = {}
      if (selectedType === 'exit') params.is_exit = true
      if (selectedType === 'guard') params.is_guard = true

      const response = await axios.get(`${API_BASE}/relays`, { params })
      setRelays(response.data.relays || [])
    } catch (error) {
      console.error('Error fetching relays:', error)
      setRelays([])
    } finally {
      setLoading(false)
    }
  }

  const drawMap = () => {
    if (!svgRef.current) return

    const width = 1200
    const height = 800
    const margin = { top: 20, right: 20, bottom: 20, left: 20 }

    // Clear previous
    d3.select(svgRef.current).selectAll('*').remove()

    const svg = d3.select(svgRef.current)
      .attr('width', width)
      .attr('height', height)

    const g = svg.append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`)

    // Create force simulation
    const simulation = d3.forceSimulation(relays)
      .force('charge', d3.forceManyBody().strength(-300))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius(5))

    // Color scale
    const colorScale = d3.scaleOrdinal()
      .domain(['guard', 'exit', 'middle'])
      .range(['#3498db', '#e74c3c', '#27ae60'])

    // Create nodes
    const node = g.append('g')
      .selectAll('circle')
      .data(relays)
      .enter()
      .append('circle')
      .attr('r', d => Math.sqrt((d.bandwidth || 1000) / 1000) * 3)
      .attr('fill', d => {
        if (d.is_guard) return colorScale('guard')
        if (d.is_exit) return colorScale('exit')
        return colorScale('middle')
      })
      .attr('stroke', '#fff')
      .attr('stroke-width', 2)
      .call(drag(simulation))

    // Add labels
    const label = g.append('g')
      .selectAll('text')
      .data(relays)
      .enter()
      .append('text')
      .text(d => d.nickname || d.id.substring(0, 8))
      .attr('font-size', 10)
      .attr('dx', 8)
      .attr('dy', 4)

    // Tooltip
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
        Country: ${d.country || 'Unknown'}
      `)
        .style('left', (event.pageX + 10) + 'px')
        .style('top', (event.pageY - 28) + 'px')
    })

    node.on('mouseout', function() {
      tooltip.transition().duration(500).style('opacity', 0)
    })

    // Update positions on tick
    simulation.on('tick', () => {
      node
        .attr('cx', d => d.x)
        .attr('cy', d => d.y)

      label
        .attr('x', d => d.x)
        .attr('y', d => d.y)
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

  if (loading) {
    return <div className="loading">Loading Tor network map...</div>
  }

  return (
    <div className="tor-map">
      <div className="container">
        <h1>Tor Network Map</h1>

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
            <label>
              Filter by type:
              <select value={selectedType} onChange={(e) => setSelectedType(e.target.value)}>
                <option value="all">All Relays</option>
                <option value="guard">Guards Only</option>
                <option value="exit">Exits Only</option>
              </select>
            </label>
            <button className="btn btn-primary" onClick={fetchRelays}>
              Refresh
            </button>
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
          </div>

          <div className="map-stats">
            <p>Total Relays: {relays.length}</p>
            <p>Guards: {relays.filter(r => r.is_guard).length}</p>
            <p>Exits: {relays.filter(r => r.is_exit).length}</p>
            <p>Middle: {relays.filter(r => !r.is_guard && !r.is_exit).length}</p>
          </div>
        </div>
      </div>
    </div>
  )
}

export default TorMap

