#!/bin/bash
# 继续跑：r4 起。收敛驱动（不指定总时长，片间 plateau 自停），预算垫 8M。
cd /home/wlk/rustfuzz || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v14
if pgrep -f "ff-cli campai[g]n" > /dev/null 2>&1; then
  echo "[heif] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"; exit 0
fi
source scripts/llm-env.sh 2>/dev/null || true
export FF_STALL_SECS=7200 FF_SEED_ACCEPT_SECS=180 FF_HEARTBEAT_STALE_SECS=7200
export FF_COVERAGE_TIMEOUT_SECS=1800
unset FF_GLOBAL_FORK 2>/dev/null || true
export FF_FUZZ_RSS_MB=1500
export FF_SEED_DIR=/home/wlk/targets/libheif/fuzzing/data/corpus
export FF_SEED_EXTRA_MAX=300
export FF_ROUND_TIMEOUT_SECS=21600
export FF_AGENT_MAX_TOKENS=16384
echo "[heif] v14 继续跑（r4 起）$(date +%H:%M:%S) k=4 slices=12 fuzz=1800s budget=8M" >> "$NOTE"
./target/release/ff-cli campaign \
  --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
  --k 4 --fuzz-secs 1800 --slices 12 --total-budget 8000000 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  >> "$B.log" 2>&1
rc=$?
echo "[heif] v14 继续跑退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
