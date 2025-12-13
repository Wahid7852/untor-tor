# Tor Traffic Analysis System

A comprehensive analytical system to trace Tor network users by correlating activity patterns and Tor node data to identify probable origin IPs behind Tor-based traffic.

## Overview

This system analyzes network traffic (PCAP files) to:
1. Detect Tor traffic flows using machine learning
2. Correlate timing patterns with Tor exit nodes
3. Reconstruct probable guard → middle → exit paths
4. Estimate guard nodes using Bayesian inference
5. Visualize the Tor network and analysis results

### 🔐 Security Features

- **JWT Authentication**: Secure token-based authentication
- **Role-Based Access Control**: Administrator, Analyst, Viewer roles
- **Audit Logging**: Comprehensive activity tracking
- **File Encryption**: AES-256 encryption for sensitive files
- **Digital Signatures**: SHA-256 signatures for report integrity

## Architecture

### Backend (FastAPI/Python)
- **PCAP Processing**: Extracts flows and timing features using Scapy
- **ML Classification**: Random Forest classifier for Tor flow detection
- **Tor Data Collection**: Fetches live consensus and Onionoo data
- **Correlation Engine**: DTW-based timing correlation with exit nodes
- **Path Reconstruction**: Reverse path inference using Tor routing rules
- **Guard Estimation**: Bayesian updating and Monte Carlo sampling
- **Database**: PostgreSQL for flows/relays, Redis for caching
- **API**: RESTful endpoints and WebSocket support

### Frontend (React)
- **Dashboard**: Upload PCAPs, view statistics, trigger analysis
- **Flow Viewer**: Browse flows, filter Tor traffic, view timelines
- **Tor Network Map**: Interactive D3.js visualization of relays
- **Analysis Results**: View correlations, guard estimates, reconstructed paths

## Project Structure

```
.
├── backend/
│   ├── main.py                 # FastAPI application entry
│   ├── config/
│   │   └── settings.py         # Configuration
│   ├── database/
│   │   ├── connection.py       # DB setup
│   │   └── models.py           # SQLAlchemy models
│   ├── services/
│   │   ├── pcap_processor.py   # PCAP parsing & flow extraction
│   │   ├── flow_processor.py   # Flow processing service
│   │   ├── tor_collector.py    # Tor data collection
│   │   ├── ml_classifier.py    # ML Tor detection
│   │   ├── correlation_engine.py # Timing correlation
│   │   ├── guard_estimator.py  # Guard estimation
│   │   └── report_generator.py # PDF report generation
│   ├── api/
│   │   └── routes.py           # API endpoints
│   ├── workers/
│   │   └── tor_refresh_worker.py # Background Tor data refresh
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── App.jsx             # Main app component
│   │   ├── components/
│   │   │   └── Layout.jsx      # Navigation layout
│   │   └── pages/
│   │       ├── Dashboard.jsx   # Main dashboard
│   │       ├── FlowViewer.jsx  # Flow browser
│   │       ├── TorMap.jsx      # Network visualization
│   │       └── AnalysisResults.jsx # Results viewer
│   ├── package.json
│   └── vite.config.js
└── README.md
```

## Quick Links

- **[Tor Detection Guide](TOR_DETECTION_GUIDE.md)** - Troubleshooting Tor flow detection
- **[Quick Start: Tor Detection](QUICK_START_TOR_DETECTION.md)** - Fast guide for detecting Tor flows
- **[Live Capture Guide](LIVE_CAPTURE_GUIDE.md)** - Automatic Tor traffic capture
- **[Migration Guide](MIGRATION_GUIDE.md)** - Database migration instructions
- **[Upload Size Config](UPLOAD_SIZE_CONFIG.md)** - Configure file upload limits
- **[Project Organization](PROJECT_ORGANIZATION.md)** - Project structure and cleanup

## Setup Instructions

### Prerequisites

- Python 3.9+
- Node.js 16+
- **Database**: PostgreSQL 12+ (local) OR Supabase (cloud) ⭐ Recommended
- **Cache**: Redis 6+ (local) OR Upstash/Redis Cloud (cloud) ⭐ Recommended

> **💡 Windows Users**: Use cloud setup! See [QUICK_START_WINDOWS.md](./QUICK_START_WINDOWS.md) for 5-minute setup.

### Backend Setup

#### Option A: Cloud Setup (Recommended for Windows)

**Use Supabase + Upstash (No local database needed!):**

1. **Set up cloud services** (see [SETUP_CLOUD.md](./SETUP_CLOUD.md)):
   - Create Supabase account and project
   - Create Upstash Redis database
   - Get connection strings

2. **Create `.env` file** in `backend/`:
   ```bash
   DATABASE_URL=postgresql://postgres:[PASSWORD]@db.[PROJECT].supabase.co:5432/postgres
   REDIS_URL=redis://default:[PASSWORD]@[ENDPOINT]:[PORT]
   SECRET_KEY=your-secret-key-here
   ```

3. **Install dependencies:**
   ```bash
   cd backend
   python -m venv venv
   venv\Scripts\activate  # Windows
   pip install -r requirements.txt
   ```

4. **Initialize database:**
   ```bash
   python init_db.py
   ```

5. **Start backend:**
   ```bash
   python main.py
   ```

#### Option B: Local Setup

1. **Install PostgreSQL and Redis** (see [SETUP.md](./SETUP.md))

2. **Install Python dependencies:**
   ```bash
   cd backend
   pip install -r requirements.txt
   ```

3. **Configure database:**
   - Create PostgreSQL database: `tor_analysis`
   - Update `backend/config/settings.py` with your database credentials
   - Or set environment variables:
     ```bash
     export DATABASE_URL="postgresql://user:password@localhost:5432/tor_analysis"
     export REDIS_URL="redis://localhost:6379/0"
     ```

4. **Initialize database:**
   ```bash
   cd backend
   python init_db.py
   ```

5. **Start the backend:**
   ```bash
   cd backend
   python main.py
   ```

The API will be available at `http://localhost:8000`

### Frontend Setup

1. **Install dependencies:**
```bash
cd frontend
npm install
```

2. **Start development server:**
```bash
npm run dev
```

The frontend will be available at `http://localhost:3000`

### Quick Run (Windows/Linux)

- Windows:
  - Open PowerShell and run: `.\scripts\run_windows.ps1`
  - Use `-BackendOnly` or `-FrontendOnly` to start a single part
  - Backend at `http://localhost:8000`, Frontend at `http://localhost:3000`
- Linux:
  - Run: `bash ./scripts/run_linux.sh`
  - Use `--backend` or `--frontend` to start a single part
  - Logs: `/tmp/backend.log`, `/tmp/frontend.log`

## Usage

### 0. Authentication

**Login to get access token:**
```bash
curl -X POST "http://localhost:8000/api/v1/auth/login" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=admin&password=admin123"
```

**Use token for authenticated requests:**
```bash
curl -H "Authorization: Bearer YOUR_TOKEN" \
  "http://localhost:8000/api/v1/flows"
```

### 1. Upload PCAP File

1. Navigate to the Dashboard
2. Click "Choose PCAP File" and select a PCAP file
3. The system will:
   - Extract flows from the PCAP
   - Run ML classification to detect Tor flows
   - Display statistics

### 2. Analyze Flows

1. Go to "Flow Viewer" to see extracted flows
2. Filter to show only Tor flows
3. Click "Analyze" on individual flows or use "Analyze All Flows" from Dashboard
4. The system will:
   - Correlate timing patterns with Tor exit nodes
   - Reconstruct probable paths
   - Update guard estimates

### 3. View Results

1. Go to "Analysis Results" page
2. View:
   - Top guard estimates with probabilities
   - Confidence evolution charts
   - Reconstructed paths (guard → middle → exit)
   - Detailed correlation scores

### 4. Explore Tor Network

1. Go to "Tor Network Map"
2. View interactive visualization of Tor relays
3. Filter by type (guards, exits, all)
4. Hover over nodes for details

### 5. Generate Report

Click "Download PDF Report" from the Dashboard to generate a forensic report.

## API Endpoints

### Authentication
- `POST /api/v1/auth/login` - User login (get access token)
- `POST /api/v1/auth/register` - Create new user (admin only)
- `GET /api/v1/auth/me` - Get current user info

### Sessions
- `POST /api/v1/sessions/` - Create analysis session
- `GET /api/v1/sessions/` - List sessions
- `GET /api/v1/sessions/{id}` - Get session details

### Flow Management
- `POST /api/v1/upload-pcap` - Upload and process PCAP file
- `GET /api/v1/flows` - List flows with pagination
- `POST /api/v1/analyze-flow/{flow_id}` - Analyze a single flow
- `POST /api/v1/analyze-all` - Analyze all Tor flows

### Tor Network
- `GET /api/v1/relays` - List Tor relays
- `GET /api/v1/relays/map` - Get network map data
- `POST /api/v1/refresh-tor-data` - Refresh Tor consensus data

### Analysis Results
- `GET /api/v1/analysis-results` - Get analysis results
- `GET /api/v1/reconstruct-path/{flow_id}` - Get reconstructed path
- `GET /api/v1/guard-estimates` - Get top guard estimates
- `GET /api/v1/generate-report` - Generate PDF report

### WebSocket
- `WS /api/v1/ws` - Real-time updates

## Features

### ML Classification
- Random Forest classifier trained on timing features
- Features: IAT patterns, burst counts, throughput, entropy, TCP timestamps
- Confidence scores for each prediction

### Timing Correlation
- DTW (Dynamic Time Warping) for timing pattern matching
- Compares flow signatures with relay behavior profiles
- Filters candidates by active time windows

### Path Reconstruction
- Reverse path inference using Tor routing rules
- Bandwidth-weighted selection
- Family and AS-level restrictions
- Multiple path alternatives

### Guard Estimation
- Bayesian updating with alpha/beta parameters
- Monte Carlo sampling for probability estimation
- Confidence evolution tracking
- Supporting flow counting

### Visualization
- D3.js force-directed graph for Tor network
- Recharts for statistical charts
- Real-time WebSocket updates
- Interactive flow timeline
- Non-technical PDF report with overview cards, detailed reasoning, and final summary
- Relay metadata enrichment in reports (nickname, IP, country)

### Server Efficiency
- Redis caching of Tor relay lists and frequent queries
- GZip compression enabled for API responses
- Limited request concurrency and keep-alive tuning for stability

### Cross-Platform
- Windows and Linux run scripts to bootstrap backend/frontend quickly
- Cloud-first option via Supabase/Upstash on Windows to avoid local DB setup

## Why This Is Effective
- Combines ML classification with timing correlation and Bayesian guard estimation
- Produces clear, presentable forensic reports suitable for non-technical audiences
- Built with modular services for rapid experimentation and scaling
- Designed for hackathon velocity but structured for future deep research

## Future Scope
- Train ML models on real labeled datasets to improve precision and recall
- Add cross-correlation and spectral measures to complement DTW
- Expand side-channel attribution with OS/NIC fingerprint libraries
- Introduce queue-based batch analysis and horizontal scaling
- Add test suites and CI with lint/type checks for robustness


## Configuration

Edit `backend/config/settings.py` or set environment variables:

- `DATABASE_URL` - PostgreSQL connection string
- `REDIS_URL` - Redis connection string
- `TOR_REFRESH_INTERVAL` - Tor data refresh interval (seconds)
- `MAX_UPLOAD_SIZE` - Maximum PCAP file size
- `MIN_CORRELATION_SCORE` - Minimum score for exit matching
- `MONTE_CARLO_SAMPLES` - Number of samples for guard estimation

## Sample Data

The system includes sample PCAP processing capabilities. For testing:
1. Use any PCAP file containing network traffic
2. The ML classifier will attempt to identify Tor flows
3. Analysis results will show correlations and path reconstructions

## Limitations

- ML model uses synthetic training data (should be trained on real Tor/non-Tor flows)
- Path reconstruction is simplified (full Tor routing rules not fully implemented)
- ASN lookup requires GeoIP2 database (optional)
- Some features require additional data sources (Zeek logs, etc.)

## Development

### Running Tests
```bash
# Backend tests (to be implemented)
cd backend
pytest

# Frontend tests (to be implemented)
cd frontend
npm test
```

### Code Structure
- Backend follows FastAPI best practices
- Frontend uses React functional components with hooks
- Services are modular and testable
- Database models use SQLAlchemy async

## License

This project is for educational and research purposes.

## References

- [Tor Metrics](https://metrics.torproject.org/)
- [Onionoo API](https://onionoo.torproject.org/)
- [Tor Project](https://www.torproject.org/)

## Contributing

Contributions welcome! Please ensure:
- Code follows existing style
- Tests are included
- Documentation is updated
- Security considerations are addressed

## Support

For issues or questions, please open an issue in the repository.

