#!/bin/bash
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v13
if pgrep -f 'faio campai[g]n' > /dev/null 2>&1; then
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
for i in $(seq 1 12); do
  echo "[heif] 第 $i 次启动 $(date +%H:%M:%S)" >> "$NOTE"
  ./target/release/faio campaign \
    --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
    --k 1 --fuzz-secs 90 --slices 2 --total-secs 10080 \
    --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
    >> "$B.log" 2>&1
  rc=$?
  echo "[heif] 退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
  # **结构性 LLM 错误（余额/鉴权/参数）不要盲重试**：
  # 2026-11-20 实测 402 Insufficient Balance 被重试 12 次，
  # 每次 5 秒，白等且刷满日志。这类错误重试一万次也一样。
  if grep -q 'HTTP 402\|Insufficient Balance\|invalid_api_key\|认证失败' "$B.log" 2>/dev/null; then
    echo "[heif] 检测到结构性 LLM 错误（余额/鉴权），停止重试" >> "$NOTE"
    break
  fi
  sleep 5
done
