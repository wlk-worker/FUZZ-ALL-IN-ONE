#!/bin/bash
# 2 小时无人值守验收（HEAD 二进制；1 轮，K=2，fuzz 7200s）。
# 在仓库根目录运行，manifest 里才会记录 git_head。
set -e
export PATH="$HOME/.cargo/bin:$PATH"
source /home/wlk/fuzz-all-in-one/scripts/llm-env.sh
cd /home/wlk/fuzz-all-in-one
exec /home/wlk/fuzz-all-in-one/target/debug/faio campaign \
  --crate tinyvec \
  --src /home/wlk/targets/tinyvec-accept \
  --base /home/wlk/runs/accept-long \
  --rounds 1 \
  --k 2 \
  --fuzz-secs 7200 \
  --agent-epochs 12 \
  --manager-epochs 12 \
  --max-round-tokens 1200000 \
  --crate-version 1.13.3
