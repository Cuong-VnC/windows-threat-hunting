[CmdletBinding()]
param([string]$PythonLauncher = 'py')
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    if (-not (Test-Path '.venv\Scripts\python.exe')) {
        & $PythonLauncher -3.11 -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Python 3.11 venv creation failed.' }
    }
    $python = Join-Path $repoRoot '.venv\Scripts\python.exe'
    & $python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
    & $python -m pip install --no-deps --no-build-isolation -e .
    if ($LASTEXITCODE -ne 0) { throw 'Local project installation failed.' }
    & $python scripts/install_tools.py
    if ($LASTEXITCODE -ne 0) { throw 'Tool installation failed.' }
    & $python scripts/check_environment.py
    if ($LASTEXITCODE -ne 0) { throw 'Environment verification failed.' }
    Write-Host 'Environment ready. Run python -m wth demo, then scripts/dashboard.ps1.'
} finally { Pop-Location }
