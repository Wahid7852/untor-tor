import React, { useEffect, useState } from 'react'
import './RefreshProgressModal.css'

function RefreshProgressModal({ isOpen, onClose, progress, phase, message }) {
  const [localProgress, setLocalProgress] = useState(0)
  const [animatedPhase, setAnimatedPhase] = useState('')

  useEffect(() => {
    if (isOpen) {
      setLocalProgress(progress || 0)
      setAnimatedPhase(phase || 'initializing')
    }
  }, [isOpen, progress, phase])

  if (!isOpen) return null

  const phaseMessages = {
    'fetch': 'Fetching relay data from Tor network...',
    'store': 'Storing relays in database...',
    'cache': 'Caching consensus data...',
    'complete': 'Refresh complete!',
    'initializing': 'Initializing refresh...'
  }

  const phaseIcon = {
    'fetch': '📡',
    'store': '💾',
    'cache': '🔄',
    'complete': '✅',
    'initializing': '⚙️'
  }

  return (
    <div className="refresh-modal-overlay" onClick={onClose}>
      <div className="refresh-modal-content" onClick={(e) => e.stopPropagation()}>
        <div className="refresh-modal-header">
          <h2>Refreshing Tor Network Data</h2>
          <button className="refresh-modal-close" onClick={onClose}>×</button>
        </div>
        
        <div className="refresh-modal-body">
          <div className="refresh-progress-container">
            <div className="refresh-progress-icon">
              {phaseIcon[animatedPhase] || '⚙️'}
            </div>
            
            <div className="refresh-progress-text">
              <div className="refresh-phase-message">
                {message || phaseMessages[animatedPhase] || 'Processing...'}
              </div>
              <div className="refresh-progress-percent">
                {localProgress}%
              </div>
            </div>
            
            <div className="refresh-progress-bar-container">
              <div 
                className="refresh-progress-bar"
                style={{ width: `${localProgress}%` }}
              >
                <div className="refresh-progress-bar-fill"></div>
              </div>
            </div>
            
            <div className="refresh-progress-steps">
              <div className={`refresh-step ${animatedPhase === 'fetch' || localProgress > 10 ? 'active' : ''} ${localProgress > 30 ? 'completed' : ''}`}>
                <span className="refresh-step-icon">1</span>
                <span className="refresh-step-label">Fetch Data</span>
              </div>
              <div className={`refresh-step ${animatedPhase === 'store' || localProgress > 30 ? 'active' : ''} ${localProgress > 80 ? 'completed' : ''}`}>
                <span className="refresh-step-icon">2</span>
                <span className="refresh-step-label">Store Relays</span>
              </div>
              <div className={`refresh-step ${animatedPhase === 'cache' || localProgress > 80 ? 'active' : ''} ${localProgress >= 100 ? 'completed' : ''}`}>
                <span className="refresh-step-icon">3</span>
                <span className="refresh-step-label">Cache Data</span>
              </div>
            </div>
          </div>
        </div>
        
        <div className="refresh-modal-footer">
          <div className="refresh-modal-note">
            This may take 1-3 minutes depending on network speed
          </div>
        </div>
      </div>
    </div>
  )
}

export default RefreshProgressModal

