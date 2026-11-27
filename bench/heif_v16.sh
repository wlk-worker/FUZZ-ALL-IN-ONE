#!/bin/bash
# 全部重跑（全新 base v16）：用今晚全部改动从头跑，k=4，不设 token 上限。
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v16
mkdir -p "$B"
if pgrep -f "faio campai[g]n" > /dev/null 2>&1; then
  echo "[heif16] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"; exit 0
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
export FAIO_LLM_RETRIES=6
export FAIO_GLOBAL_FORK=1

for try in 1 2 3; do
  echo "[heif16] 第 ${try} 次尝试 $(date +%H:%M:%S) k=4 slices=24 fuzz=14400s" >> "$NOTE"
  ./target/release/faio campaign \
    --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
    --k 4 --fuzz-secs 14400 --slices 24 \
    --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
    >> "$B.log" 2>&1
  rc=$?
  echo "[heif16] 第 ${try} 次退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
  [ "$rc" -eq 0 ] && exit 0
  last=$(tail -40 "$B.log" | grep -oE 'state error: [^\n]*|llm error: [^\n]*' | tail -1)
  echo "[heif16] 失败原因: ${last:-unknown}" >> "$NOTE"
  case "$last" in
    *"LLM 失败"*|*"llm error"*|*"没有任何输出增长"*|*"子命令超时"*) sleep 60 ;;
    *) exit "$rc" ;;
  esac
done
exit 1
