$ErrorActionPreference = "Stop"
$Dashboard = Join-Path (Split-Path -Parent $PSScriptRoot) "dashboard"
Set-Location $Dashboard
npm install
if ($LASTEXITCODE -ne 0) { throw "npm install failed: $LASTEXITCODE" }
npm run dev
if ($LASTEXITCODE -ne 0) { throw "npm run dev failed: $LASTEXITCODE" }
