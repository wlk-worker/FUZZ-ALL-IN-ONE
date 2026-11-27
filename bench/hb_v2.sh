#!/bin/bash
# harfbuzz v2 跑批：全新 base，带 UBSan + 全部探索/判定修复
# 与旧 base（/home/wlk/runs/harfbuzz）对照：旧版 12 轮 1673/14226，0 漏洞，3911 假 crash
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/hb_v2.log
B=/home/wlk/runs/harfbuzz-v2

if pgrep -f 'faio campai[g]n' > /dev/null 2>&1; then
  echo "[hb_v2] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"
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

# 同一轮的失败次数上限：轮次失败是确定性的（同一个 elite → 同样的结果），
# 原样重试只会白烧 token（实测每轮约 26 万 token）。
SAME_ROUND_FAILS=0
LAST_ROUND_FAILED=""
for i in $(seq 1 20); do
  if [ -f "$B/r12/campaign_round_complete.json" ]; then
    echo "[hb_v2] r12 已完成，结束 $(date +%H:%M:%S)" >> "$NOTE"
    break
  fi
  echo "[hb_v2] 第 $i 次启动 $(date +%H:%M:%S)" >> "$NOTE"
  ./target/release/faio campaign \
    --crate harfbuzz --src /home/wlk/targets/harfbuzz --base "$B" --lang c \
    --k 4 --fuzz-secs 600 --slices 6 --total-secs 10080 \
    --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
    >> "$B.log" 2>&1
  RC=$?
  echo "[hb_v2] 退出 rc=$RC $(date +%H:%M:%S)" >> "$NOTE"
  # 找最近一次失败的轮次目录名
  LATEST=$(ls -d "$B"/attempts/r*-* 2>/dev/null | tail -1)
  if [ "$RC" != "0" ] && [ "$LATEST" = "$LAST_ROUND_FAILED" ]; then
    SAME_ROUND_FAILS=$((SAME_ROUND_FAILS + 1))
  else
    SAME_ROUND_FAILS=0
  fi
  LAST_ROUND_FAILED="$LATEST"
  if [ "$SAME_ROUND_FAILS" -ge 2 ]; then
    echo "[hb_v2] 同一轮连续失败 ${SAME_ROUND_FAILS} 次，停止（避免白烧 token）。" >> "$NOTE"
    echo "[hb_v2] 失败原因见 $LATEST/round_report.md" >> "$NOTE"
    break
  fi
  sleep 5
done
