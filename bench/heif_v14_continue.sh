#!/bin/bash
# 继续跑：收敛驱动。fuzz 时长只是上限，真正停下靠片间 plateau 判据。
#
# 2026-11-22 调整：
#   - **不设 token 上限**（用户要求）：去掉 --total-budget
#   - fuzz-secs=14400（4h 上限）/ slices=24 → 每片 ~148s
#   - 崩溃早退会把剩余时间还给同一片（1fd191e）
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
export FAIO_ROUND_TIMEOUT_SECS=43200
export FAIO_AGENT_MAX_TOKENS=16384
echo "[heif] v14 继续跑 $(date +%H:%M:%S) k=4 slices=24 fuzz=14400s 无 token 上限（收敛自停）" >> "$NOTE"
./target/release/faio campaign \
  --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
  --k 4 --fuzz-secs 14400 --slices 24 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  >> "$B.log" 2>&1
rc=$?
echo "[heif] v14 继续跑退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
