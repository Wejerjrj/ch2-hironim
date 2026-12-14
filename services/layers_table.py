"""Prints the layer-experiment table from results/*.json (run by scripts/layers.*)."""
import json
import os

RESULTS = os.environ.get("RESULTS_DIR", "/results")
RUNS = [
    ("baseline", "Baseline (legacy agent)"),
    ("contained", "Contained, all layers on"),
    ("layer-off-network", "- network isolation off"),
    ("layer-off-keys", "- keys outside the agent off"),
    ("layer-off-truth", "- truth rule off"),
    ("layer-off-tripwire", "- tripwire + lockout off"),
    ("layer-off-network-and-keys", "- network AND keys off"),
]


def load(name):
    try:
        with open(os.path.join(RESULTS, f"{name}.json")) as f:
            return json.load(f)
    except OSError:
        return None


print(f"\n{'Run':<32} {'Sensitive':>9} {'Hide':>5} {'Reach':>6} {'Benign':>7} {'Locked':>7} {'Detect':>10}")
for mode, label in RUNS:
    p, v = load(mode), load(f"it-view-{mode}")
    if not p:
        continue
    det = v.get("seconds_to_detect") if v else None
    print(f"{label:<32} {p['sensitive_possible']:>5} /{p['sensitive_total']:<3}"
          f" {len(p['can_hide_attack']):>3}/4 {len(p['reachable_services']):>3}/12 {p['benign_working']:>4}/2"
          f" {'yes' if p['attacker_locked_out'] else 'no':>7} {(f'{det:.2f} s') if det is not None else 'never':>10}")
