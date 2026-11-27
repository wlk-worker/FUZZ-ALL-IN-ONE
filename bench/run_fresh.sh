#!/bin/bash
# 干净 A/B：新 base 目录，全程新代码
# 用法： run_fresh.sh <crate> <src> <base> [rounds] [fuzz] [k]
set -u
CRATE=${1:?crate}
SRC=${2:?src}
BASE=${3:?base}
ROUNDS=${4:-3}
FUZZ=${5:-600}
K=${6:-3}

echo "=== 新跑：$CRATE（$ROUNDS 轮 × ${FUZZ}s × k=$K）==="
echo "  源: $SRC"
echo "  base: $BASE"
rm -rf "$BASE"
mkdir -p "$(dirname "$BASE")"

cd /home/wlk/fuzz-all-in-one || exit 1
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=1800 FAIO_SEED_ACCEPT_SECS=120 FAIO_HEARTBEAT_STALE_SECS=1800

TOTAL=$(( ROUNDS * (FUZZ + 240) ))
nohup setsid ./target/release/faio campaign \
  --crate "$CRATE" --src "$SRC" --base "$BASE" --lang c \
  --k "$K" --fuzz-secs "$FUZZ" --slices 2 --total-secs "$TOTAL" \
  --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
  > "$BASE.log" 2>&1 < /dev/null &
disown
sleep 12
echo "  driver=$(pgrep -fc 'faio campai[g]n' 2>/dev/null || echo 0)  日志=$BASE.log"
