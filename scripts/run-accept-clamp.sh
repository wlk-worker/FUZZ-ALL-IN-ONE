#!/bin/bash
# K 钳制真跑：请求 K=8、预算 700k（per-slot 350k）-> 实际只扇出 2 路。
set -e
export PATH="$HOME/.cargo/bin:$PATH"
source /home/wlk/fuzz-all-in-one/scripts/llm-env.sh
exec /home/wlk/fuzz-all-in-one/target/debug/faio campaign \
  --crate tinyvec \
  --src /home/wlk/targets/tinyvec-clean \
  --base /home/wlk/runs/accept-clamp \
  --rounds 1 \
  --k 8 \
  --fuzz-secs 30 \
  --agent-epochs 4 \
  --manager-epochs 4 \
  --max-round-tokens 700000 \
  --crate-version 1.13.3
