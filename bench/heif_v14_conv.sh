#!/bin/bash
# 收敛驱动：不指定总时长，靠 slice 间 plateau 判据自己停。
#   --slices 12       每层最多切 12 片（片间判 plateau，可提前停）
#   --fuzz-secs 1800  整轮 fuzz 预算上限（真正停下由收敛判据决定）
#   --total-budget    跨轮 token 安全垫（防止无人值守跑飞）
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v14
if pgrep -f "faio campai[g]n" > /dev/null 2>&1; then
  echo "[heif] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"; exit 0
fi
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=7200 FAIO_SEED_ACCEPT_SECS=180 FAIO_HEARTBEAT_STALE_SECS=7200
export FAIO_COVERAGE_TIMEOUT_SECS=1800
unset FAIO_GLOBAL_FORK 2>/dev/null || true
export FAIO_FUZZ_RSS_MB=1500
export FAIO_SEED_DIR=/home/wlk/targets/libheif/fuzzing/data/corpus
export FAIO_SEED_EXTRA_MAX=300
export FAIO_ROUND_TIMEOUT_SECS=21600
export FAIO_AGENT_MAX_TOKENS=16384
echo "[heif] v14 收敛轮启动 $(date +%H:%M:%S) k=4 slices=12 fuzz=1800s 无总时长" >> "$NOTE"
./target/release/faio campaign \
  --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
  --k 4 --fuzz-secs 1800 --slices 12 --total-budget 3000000 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  >> "$B.log" 2>&1
rc=$?
echo "[heif] v14 收敛轮退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
