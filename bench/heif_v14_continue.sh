#!/bin/bash
# 继续跑：收敛驱动。fuzz 时长只是上限，真正停下靠片间 plateau 判据。
#
# 2026-11-21 调整（r4 实测后）：原来 fuzz-secs=1800 / slices=12 →
#   全局层 180s（3 片×60s）、SP 层 405s（12 片×~34s）→ 每片太短，两个槽位
#   都停在 "improving(第12片仍有新边)"，即**被切片上限截停，不是收敛**。
#   fuzz 时间不花 token（token 花在 agent 上），所以把上限放大、让 plateau 决定：
#     fuzz-secs=14400（4h 上限）→ 全局层 1440s、SP 层 3240s
#     slices=24 → 每片 ~135s（比 34s 长 4 倍，边际速率判据才有意义）
#   收敛的槽位会在连续 3 片零新边后自己停（≈7 分钟），不收敛的才吃满 24 片。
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
export FF_ROUND_TIMEOUT_SECS=43200
export FF_AGENT_MAX_TOKENS=16384
echo "[heif] v14 继续跑 $(date +%H:%M:%S) k=4 slices=24 fuzz=14400s budget=8M（收敛自停）" >> "$NOTE"
./target/release/ff-cli campaign \
  --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
  --k 4 --fuzz-secs 14400 --slices 24 --total-budget 8000000 \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  >> "$B.log" 2>&1
rc=$?
echo "[heif] v14 继续跑退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
