$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    & .\.venv\Scripts\python.exe -m streamlit run app/dashboard.py
    if ($LASTEXITCODE -ne 0) { throw 'Dashboard exited with an error.' }
} finally { Pop-Location }
