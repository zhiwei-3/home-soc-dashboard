$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Write-Host "[setup] Creating virtual environment in .venv..."
    python -m venv .venv
    Write-Host "[setup] Installing dependencies from requirements.txt..."
    & $venvPython -m pip install --upgrade pip -q
    & $venvPython -m pip install -r requirements.txt
}

& $venvPython run.py
