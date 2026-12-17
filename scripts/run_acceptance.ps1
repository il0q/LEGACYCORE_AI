$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [string[]]$Arguments = @()
    )

    Write-Host "`n>>> $Executable $($Arguments -join ' ')" -ForegroundColor Cyan
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE : $Executable"
    }
}

Invoke-Checked "python" @("--version")
Invoke-Checked "python" @("-m", "pip", "install", "-r", "requirements.txt")
Invoke-Checked "cargo" @("fmt", "--manifest-path", "modern_rust/Cargo.toml")
Invoke-Checked "cargo" @("test", "--manifest-path", "modern_rust/Cargo.toml", "--release")
Invoke-Checked "cargo" @("build", "--manifest-path", "modern_rust/Cargo.toml", "--release")
Invoke-Checked "python" @("-m", "compileall", "-q", "legacy_emulator", "verification", "server")
Invoke-Checked "python" @("-m", "pytest", "-q", "-rs", "verification/test_acceptance_v02.py")

Write-Host "`n>>> python verification/differential_test.py" -ForegroundColor Cyan
& python "verification/differential_test.py"
$VerificationExitCode = $LASTEXITCODE

if (Test-Path "reports/run_status.json") {
    Write-Host "`n>>> reports/run_status.json" -ForegroundColor Yellow
    Get-Content "reports/run_status.json" -Raw
}
if (Test-Path "reports/verification_report.json") {
    Write-Host "`n>>> reports/verification_report.json" -ForegroundColor Yellow
    Get-Content "reports/verification_report.json" -Raw
}

if ($VerificationExitCode -ne 0) {
    throw "Differential verification did not return APPROVED (exit $VerificationExitCode)."
}
Write-Host "`nAll acceptance commands completed and the differential gate returned APPROVED." -ForegroundColor Green
