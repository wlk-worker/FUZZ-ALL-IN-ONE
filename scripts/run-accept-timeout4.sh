#!/bin/bash
# B5 端到端：超时发生在 fuzz 阶段，验证 fuzz 子进程（独立进程组）也被回收。
set -e
export PATH="$HOME/.cargo/bin:$PATH"
export FAIO_ROUND_TIMEOUT_SECS=900
source /home/wlk/fuzz-all-in-one/scripts/llm-env.sh
cd /home/wlk/fuzz-all-in-one
exec /home/wlk/fuzz-all-in-one/target/debug/faio campaign \
  --crate tinyvec \
  --src /home/wlk/targets/tinyvec-accept \
  --base /home/wlk/runs/accept-timeout4 \
  --rounds 1 \
  --k 1 \
  --fuzz-secs 7200 \
  --agent-epochs 12 \
  --manager-epochs 12 \
  --max-round-tokens 800000 \
  --crate-version 1.13.3
