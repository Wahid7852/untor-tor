Param(
  [switch]$BackendOnly = $false,
  [switch]$FrontendOnly = $false
)

Write-Host "Starting Tor Traffic Analysis System (Windows)" -ForegroundColor Cyan

if (-not $FrontendOnly) {
  Write-Host "Setting up backend..." -ForegroundColor Green
  Set-Location -Path "$PSScriptRoot\..\backend"
  if (-not (Test-Path ".\venv")) {
    python -m venv venv
  }
  .\venv\Scripts\activate
  pip install --upgrade pip
  pip install -r requirements.txt
  Write-Host "Launching backend API..." -ForegroundColor Green
  $env:PAGER = "cat"
  Start-Process -FilePath "python" -ArgumentList "main.py" -WorkingDirectory (Get-Location)
}

if (-not $BackendOnly) {
  Write-Host "Setting up frontend..." -ForegroundColor Green
  Set-Location -Path "$PSScriptRoot\..\frontend"
  if (-not (Test-Path ".\node_modules")) {
    npm install
  }
  Write-Host "Launching frontend dev server..." -ForegroundColor Green
  Start-Process -FilePath "npm" -ArgumentList "run dev" -WorkingDirectory (Get-Location)
}

Write-Host "Backend: http://localhost:8000  Frontend: http://localhost:3000" -ForegroundColor Yellow
