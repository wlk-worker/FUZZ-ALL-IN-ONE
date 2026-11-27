#!/bin/bash
# ② 已知漏洞复现：在 CVE-2023-4863 的受影响版本上跑同一套流水线。
#
# 用法： bench/run_cve.sh [rounds] [fuzz_secs] [k]
# 关键：**可续跑**。源码副本与构建产物保留，重跑时不再复制源码、也不重派 Builder
#       （facts.json 在 → 驱动直接复用插桩库，省 ~50 万 token）。
set -u
ROUNDS=${1:-2}
FUZZ=${2:-600}
K=${3:-2}
SRC=/home/wlk/targets/libwebp-cve4863
WORK=/tmp/bench-cve4863
BASE=/home/wlk/runs/bench-cve4863
LOG=$BASE.log

echo "=== CVE-2023-4863 复现（${ROUNDS} 轮 × ${FUZZ}s × k=${K}）==="
echo "  源: $SRC（$(cd "$SRC" && git rev-parse --short HEAD 2>/dev/null)）"

if [ -f "$BASE/src/build/facts.json" ] && [ -f "$BASE/src/build/build.sh" ]; then
  echo "  复用已有构建：$BASE/src/build（跳过源码复制与 Builder）"
  WORK="$BASE/src"
else
  rm -rf "$WORK" "$BASE"
  cp -a "$SRC" "$WORK" || { echo "复制失败"; exit 1; }
  rm -rf "$WORK/.git"
  echo "  首次构建：$WORK"
fi

cd /home/wlk/fuzz-all-in-one || exit 1
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=1800 FAIO_SEED_ACCEPT_SECS=120 FAIO_HEARTBEAT_STALE_SECS=1800

TOTAL=$(( ROUNDS * (FUZZ + 240) ))
setsid ./target/release/faio campaign \
  --crate webp-cve4863 --src "$WORK" --base "$BASE" --lang c \
  --k "$K" --fuzz-secs "$FUZZ" --slices 2 --total-secs "$TOTAL" \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  > "$LOG" 2>&1 < /dev/null &
PID=$!
disown
echo "  pid=$PID  日志=$LOG"

for i in $(seq 1 $(( (TOTAL / 60) + 90 ))); do
  sleep 30
  kill -0 "$PID" 2>/dev/null || break
done

echo
echo "=== 判定 ==="
HIT=0
if [ -f "$BASE/findings-report.md" ]; then
  head -6 "$BASE/findings-report.md"
  HIT=$(grep -acE 'huffman_utils\.c|vp8l_dec\.c' "$BASE/findings-report.md" 2>/dev/null || echo 0)
fi
echo "  crash artifact: $(find "$BASE"/r*/fuzzers -path '*/crashes/crash-*' -type f 2>/dev/null | wc -l)"
echo "  CVE 相关命中: ${HIT:-0}"
if [ "${HIT:-0}" -gt 0 ]; then
  echo "  ✅ 复现：在受影响版本上找到了 CVE 所在路径的内存错误"
else
  echo "  ❌ 本次未复现（看 crash 数与覆盖再判断是预算还是能力问题）"
fi
