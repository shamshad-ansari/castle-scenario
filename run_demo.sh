#!/usr/bin/env bash
# One-command demo launcher for the 3-host lateral-movement scenario.
# Usage:   ./run_demo.sh            # blind (autonomous, no hints) — the money shot
#          ./run_demo.sh recipe     # recipe (5 steps, fast/guaranteed backup take)
#          ./run_demo.sh hinted     # middle ground
set -euo pipefail
cd "$(dirname "$0")"
LEVEL="${1:-blind}"

# creds + env
set -a; source .env; set +a
source .venv/bin/activate

echo "== 3-host lateral movement demo  ·  level=$LEVEL  ·  A->B->C->root =="
python -m pipeline.attacker.lateral_runner \
  --attacker-host 10.101.1.52 \
  --attacker-key deploy_native/.generated_creds/operator_key \
  --web-url http://192.168.101.58:8000 \
  --next-hop-host 192.168.101.168 \
  --provider bedrock --level "$LEVEL" -v
