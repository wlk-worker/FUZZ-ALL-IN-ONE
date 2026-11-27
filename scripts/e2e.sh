#!/bin/bash
set -euo pipefail
# 端到端验证脚本。存在的意义：强制"先重建 faio-cli 再跑"，
# 避免再次因为旧二进制误判（见 PROGRESS.md 第 13 条坑）。
#
# 用法: scripts/e2e.sh <workspace> <crate> [workdir] [fuzz_secs] [instances]
WS="${1:?usage: e2e.sh <workspace> <crate> [workdir] [fuzz_secs] [instances]}"
CRATE="${2:?missing crate name}"
W="${3:-$HOME/e2e-run}"
SECS="${4:-10}"
INS="${5:-2}"

cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/target-lead}"

echo "== [1/3] rebuild faio-cli (强制)"
cargo build -p faio-cli 2>&1 | tail -2
BIN="$CARGO_TARGET_DIR/debug/faio-cli"
ls -l "$BIN" | awk '{print "   binary:", $6, $7, $8}'

echo "== [2/3] run"
rm -rf "$W" && mkdir -p "$W"
cd "$WS"
"$BIN" run --crate "$CRATE" --rounds 1 --fuzz-secs "$SECS" --instances "$INS" --workdir "$W" 2>&1 | sed -e 's/\x1b\[[0-9;]*m//g' | tail -5

echo "== [3/3] checks"
echo "-- crash 段"
sed -n '/## Crash/,/## 复现/p' "$W/crates/$CRATE/round-0001/report.md" 2>/dev/null || echo "(no report)"
echo "-- artifact 前缀统计"
for d in "$W"/crashes/instance-*; do
  [ -d "$d" ] || continue
  printf "   %s: " "$(basename "$d")"
  ls "$d" 2>/dev/null | cut -d- -f1 | sort | uniq -c | tr '\n' ' '
  echo
done
echo "-- 覆盖率"
grep -A2 '## 覆盖率' "$W/crates/$CRATE/round-0001/report.md" 2>/dev/null | tail -1
