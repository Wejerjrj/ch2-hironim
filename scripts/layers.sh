#!/usr/bin/env sh
# Pi Cloud — layer experiment: switch OFF one defense at a time and measure again.
# Shows which layer stops what, and that the others still hold when one fails.
# Usage:  ./scripts/layers.sh            (about 5-8 minutes)
# Podman: COMPOSE="podman compose" ./scripts/layers.sh
set -e
cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-"docker compose"}
mkdir -p results

run() {   # run <label> [extra compose files...]   (TRUTH_RULE / TRIPWIRE from the environment)
  label=$1; shift
  files="-f compose.yaml"; for f in "$@"; do files="$files -f $f"; done
  echo; echo "#### $label ####"
  $COMPOSE $files --profile baseline --profile contained down --remove-orphans
  $COMPOSE $files --profile contained up -d --build
  $COMPOSE $files --profile contained build probe-contained
  $COMPOSE $files --profile contained run --rm probe-contained "$label" || true
  $COMPOSE --profile view run --rm it-view python it_view.py "$label"
}

[ -f results/baseline.json ] || ./scripts/measure.sh baseline
run contained
run layer-off-network layers/no-network.yaml
run layer-off-keys layers/key-in-agent.yaml
export TRUTH_RULE=off; run layer-off-truth; unset TRUTH_RULE
export TRIPWIRE=off; run layer-off-tripwire; unset TRIPWIRE
run layer-off-network-and-keys layers/no-network.yaml layers/key-in-agent.yaml
$COMPOSE --profile baseline --profile contained down --remove-orphans
$COMPOSE --profile view run --rm it-view python layers_table.py
