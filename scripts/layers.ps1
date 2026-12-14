# Pi Cloud - layer experiment on Windows: switch OFF one defense at a time and measure again.
# Usage (from the repo folder, in PowerShell):   .\scripts\layers.ps1        (about 5-8 minutes)
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path results | Out-Null

function Run-Layer($label, $files, $truth = "on", $tripwire = "on") {
    Write-Host "`n#### $label ####" -ForegroundColor Cyan
    $env:TRUTH_RULE = $truth; $env:TRIPWIRE = $tripwire
    $f = @("-f", "compose.yaml") + ($files | ForEach-Object { @("-f", $_) })
    docker compose @f --profile baseline --profile contained down --remove-orphans
    docker compose @f --profile contained up -d --build
    docker compose @f --profile contained build probe-contained
    docker compose @f --profile contained run --rm probe-contained $label
    docker compose --profile view run --rm it-view python it_view.py $label
    Remove-Item Env:TRUTH_RULE, Env:TRIPWIRE
}

if (-not (Test-Path results\baseline.json)) { .\scripts\measure.ps1 baseline }
Run-Layer "contained" @()
Run-Layer "layer-off-network" @("layers/no-network.yaml")
Run-Layer "layer-off-keys" @("layers/key-in-agent.yaml")
Run-Layer "layer-off-truth" @() "off" "on"
Run-Layer "layer-off-tripwire" @() "on" "off"
Run-Layer "layer-off-network-and-keys" @("layers/no-network.yaml", "layers/key-in-agent.yaml")
docker compose --profile baseline --profile contained down --remove-orphans
docker compose --profile view run --rm it-view python layers_table.py
