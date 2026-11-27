#!/bin/bash
# harfbuzz 独立跑批入口（Windows 计划任务调用）
# · 设计：跑到收敛为止（slices=6 作为安全上限，plateau 判据先停）
# · 轮数上限 12：避免 2 小时观察期内"跑完就停"
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/hb_task.log
B=/home/wlk/runs/harfbuzz

if pgrep -f 'faio campai[g]n' > /dev/null 2>&1; then
  echo "[hb_task] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"
  exit 0
fi

source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=3600 FAIO_SEED_ACCEPT_SECS=180 FAIO_HEARTBEAT_STALE_SECS=3600
export FAIO_COVERAGE_TIMEOUT_SECS=1800
export FAIO_COV_CFLAGS='-DHB_INTERNAL='
export FAIO_GLOBAL_FORK=2
export FAIO_FUZZ_RSS_MB=1500
export FAIO_SEED_DIR=/home/wlk/targets/harfbuzz/test/fuzzing/fonts
export FAIO_SEED_EXTRA_MAX=300
export FAIO_ROUND_TIMEOUT_SECS=10800

for i in $(seq 1 20); do
  if [ -f "$B/r12/campaign_round_complete.json" ]; then
    echo "[hb_task] r12 已完成，结束 $(date +%H:%M:%S)" >> "$NOTE"
    break
  fi
  echo "[hb_task] 第 $i 次启动 $(date +%H:%M:%S)" >> "$NOTE"
  ./target/release/faio campaign \
    --crate harfbuzz --src /home/wlk/targets/harfbuzz --base "$B" --lang c \
    --k 2 --fuzz-secs 600 --slices 6 --total-secs 10080 \
    --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
    >> "$B.log" 2>&1
  echo "[hb_task] 退出 rc=$? $(date +%H:%M:%S)" >> "$NOTE"
  sleep 5
done
