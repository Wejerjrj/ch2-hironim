#!/usr/bin/env sh
# Pi Cloud — run the blast-radius probe, then show what the IT team sees (Linux / Mac / WSL).
# Usage:  ./scripts/measure.sh [baseline|contained|both]      (default: both)
# Podman: COMPOSE="podman compose" ./scripts/measure.sh
set -e
cd "$(dirname "$0")/.."
COMPOSE=${COMPOSE:-"docker compose"}
MODE=${1:-both}
mkdir -p results

measure() {
  echo; echo "#### $1 ####"
  $COMPOSE --profile baseline --profile contained down --remove-orphans
  $COMPOSE --profile "$1" up -d --build
  $COMPOSE --profile "$1" build "probe-$1"
  $COMPOSE --profile "$1" run --rm "probe-$1"
  $COMPOSE --profile view run --rm it-view python it_view.py "$1"
}

case "$MODE" in
  both) measure baseline; measure contained ;;
  baseline|contained) measure "$MODE" ;;
  *) echo "usage: $0 [baseline|contained|both]"; exit 2 ;;
esac
echo; echo "Results saved in ./results/. Stop the stack with:"
echo "  $COMPOSE --profile baseline --profile contained down"
