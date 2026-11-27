#!/bin/bash
# 基准测试：注入已知缺陷，看流水线能否自己找到。
#
# 用法：  bench/run_bench.sh <defect> [rounds] [fuzz_secs] [k]
#   defect   = d1_riff_oob | control
#   rounds   = 默认 2
#   fuzz_secs= 默认 300
#   k        = 默认 3（多路提高"打到 decode/demux 入口"的概率）
#
# 关键：用 FAIO_REQUIRED_ENTRIES 把入口钉死。
#   实测（2026-11-16）：webp 的 mux 路径不经过 ParseHeadersInternal，
#   decode/demux 才经过；不钉入口的话基准时通时不通，无法当回归测试。
set -u
DEFECT=${1:?用法: run_bench.sh <defect> [rounds] [fuzz_secs] [k]}
ROUNDS=${2:-2}
FUZZ=${3:-300}
K=${4:-3}
SRC=/home/wlk/targets/libwebp
WORK=/tmp/bench-$DEFECT
BASE=/home/wlk/runs/bench-$DEFECT
LOG=$BASE.log
BENCH_DIR=$(cd "$(dirname "$0")" && pwd)

echo "=== 基准：$DEFECT（${ROUNDS} 轮 × ${FUZZ}s × k=${K}）==="

rm -rf "$WORK" "$BASE"
cp -a "$SRC" "$WORK" || { echo "复制源码失败"; exit 1; }
if [ "$DEFECT" != "control" ]; then
  python3 "$BENCH_DIR/defects/$DEFECT.py" "$WORK" || { echo "注入失败"; exit 1; }
else
  echo "  对照组：不注入任何缺陷"
fi

cd /home/wlk/fuzz-all-in-one || exit 1
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=1200 FAIO_SEED_ACCEPT_SECS=120
# 基准固定条件：harness 必须打到 decode/demux 入口（注入点在这条路径上）
export FAIO_REQUIRED_ENTRIES="WebPDecode,WebPDecodeRGBA,WebPDecodeBGRA,WebPDemux,WebPDemuxPartial,WebPGetInfo"
TOTAL=$(( ROUNDS * (FUZZ + 240) ))
nohup ./target/release/faio campaign \
  --crate webp-bench --src "$WORK" --base "$BASE" --lang c \
  --k "$K" --fuzz-secs "$FUZZ" --slices 2 --total-secs "$TOTAL" \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  > "$LOG" 2>&1 &
PID=$!
echo "  pid=$PID  日志=$LOG"
echo "  要求入口: $FAIO_REQUIRED_ENTRIES"

for i in $(seq 1 $(( (TOTAL / 60) + 90 ))); do
  sleep 30
  kill -0 "$PID" 2>/dev/null || break
done

echo
echo "=== 判定 ==="
HIT=0
if [ -f "$BASE/findings-report.md" ]; then
  grep -aE '确定|疑似' "$BASE/findings-report.md" 2>/dev/null | head -4
  HIT=$(grep -acE 'webp_dec\.c|huffman_utils\.c|vp8l_dec\.c' "$BASE/findings-report.md" 2>/dev/null || echo 0)
  echo "  命中注入文件的行数: $HIT"
fi
CRASH=$(find "$BASE"/r*/fuzzers -path '*/crashes/crash-*' -type f 2>/dev/null | wc -l)
echo "  crash artifact 数: $CRASH"
echo
if [ "$DEFECT" = "control" ]; then
  echo "  对照组完成（预期 0 命中）"
elif [ "${HIT:-0}" -gt 0 ]; then
  echo "  ✅ PASS：流水线自己找到了注入的缺陷，并写进了 findings"
elif [ "${CRASH:-0}" -gt 0 ]; then
  echo "  ⚠️ 抓到了 crash 但没进 findings —— 查 triage/记账链路"
else
  echo "  ❌ FAIL：没有 crash（入口没打到 / 预算不足）"
fi
