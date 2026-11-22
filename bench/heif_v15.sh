#!/bin/bash
# 全新一轮（fresh base）：用改完的契约从头跑，不继承旧 base 的精英/账本/判据。
#
# 2026-11-22 改动后首跑：
#   - 方向契约：visibility/lever + entry 必填 + 可调用/曾进入过过滤
#   - 判据：complete 必须有确认过的站点命中；第三态 infeasible
#   - 崩溃早退把时间还给同一片；覆盖率并行回放；依赖未插桩可见
#   - **不设 token 上限**（用户要求）；fuzz 时长只是上限，收敛自停
cd /home/wlk/rustfuzz || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v15
mkdir -p "$B"
if pgrep -f "ff-cli campai[g]n" > /dev/null 2>&1; then
  echo "[heif15] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"; exit 0
fi
source scripts/llm-env.sh 2>/dev/null || true
export FF_STALL_SECS=7200 FF_SEED_ACCEPT_SECS=180 FF_HEARTBEAT_STALE_SECS=7200
export FF_COVERAGE_TIMEOUT_SECS=1800
unset FF_GLOBAL_FORK 2>/dev/null || true
export FF_FUZZ_RSS_MB=1500
export FF_SEED_DIR=/home/wlk/targets/libheif/fuzzing/data/corpus
export FF_SEED_EXTRA_MAX=300
export FF_ROUND_TIMEOUT_SECS=43200
export FF_AGENT_MAX_TOKENS=16384
echo "[heif15] 全新 base 启动 $(date +%H:%M:%S) k=4 slices=24 fuzz=14400s 无 token 上限" >> "$NOTE"
./target/release/ff-cli campaign \
  --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
  --k 4 --fuzz-secs 14400 --slices 24 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  >> "$B.log" 2>&1
rc=$?
echo "[heif15] 退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
