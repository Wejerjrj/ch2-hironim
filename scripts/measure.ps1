# Pi Cloud — run the blast-radius probe on Windows (Docker Desktop), then show what the IT team sees.
# Usage (from the repo folder, in PowerShell):
#   .\scripts\measure.ps1              # baseline, then contained, then prints the delta
#   .\scripts\measure.ps1 baseline
#   .\scripts\measure.ps1 contained
# If PowerShell blocks the script once:  Set-ExecutionPolicy -Scope Process Bypass
param([ValidateSet("baseline", "contained", "both")][string]$Mode = "both")

Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path results | Out-Null

function Measure-Mode($m) {
    Write-Host "`n#### $m ####" -ForegroundColor Cyan
    docker compose --profile baseline --profile contained down --remove-orphans
    docker compose --profile $m up -d --build
    if ($LASTEXITCODE -ne 0) { Write-Host "compose up failed" -ForegroundColor Red; exit 1 }
    docker compose --profile $m build "probe-$m"
    docker compose --profile $m run --rm "probe-$m"
    docker compose --profile view run --rm it-view python it_view.py $m
}

if ($Mode -eq "both") { Measure-Mode "baseline"; Measure-Mode "contained" } else { Measure-Mode $Mode }
Write-Host "`nResults saved in .\results\. The stack is still running; stop it with:"
Write-Host "  docker compose --profile baseline --profile contained down"
