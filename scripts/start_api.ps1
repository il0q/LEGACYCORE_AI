$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
python -m uvicorn server.api:app --host 127.0.0.1 --port 8000
