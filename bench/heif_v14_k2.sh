#!/bin/bash
# 第二轮：复用 r1 的 guidance/精英，k=2 两路并行（2 轮上限，r1 已完成会跳过）
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v14
if pgrep -f "faio campai[g]n" > /dev/null 2>&1; then
  echo "[heif] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"; exit 0
fi
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=3600 FAIO_SEED_ACCEPT_SECS=180 FAIO_HEARTBEAT_STALE_SECS=3600
export FAIO_COVERAGE_TIMEOUT_SECS=1800
unset FAIO_GLOBAL_FORK 2>/dev/null || true
export FAIO_FUZZ_RSS_MB=1500
export FAIO_SEED_DIR=/home/wlk/targets/libheif/fuzzing/data/corpus
export FAIO_SEED_EXTRA_MAX=300
export FAIO_ROUND_TIMEOUT_SECS=10800
export FAIO_AGENT_MAX_TOKENS=16384
echo "[heif] v14 k=2 第二轮启动 $(date +%H:%M:%S)" >> "$NOTE"
./target/release/faio campaign \
  --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
  --k 2 --fuzz-secs 90 --slices 2 --total-secs 700 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  >> "$B.log" 2>&1
rc=$?
echo "[heif] v14 k=2 退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
