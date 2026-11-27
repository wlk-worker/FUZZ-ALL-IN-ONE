#!/bin/bash
# 跑完整基准套件：control（假阳性基线）→ D1 → D2 → D3
# 每个 2 轮 × 300s；顺序执行，结果写进 /tmp/bench-suite.log
set -u
cd /home/wlk/fuzz-all-in-one || exit 1
OUT=/tmp/bench-suite.log
: > "$OUT"
for d in control d1_riff_oob d2_heap_write d3_uaf; do
  echo "================ $d $(date +%H:%M:%S) ================" >> "$OUT"
  bash bench/run_bench.sh "$d" 2 300 >> "$OUT" 2>&1
  echo "---- $d 完成 $(date +%H:%M:%S) ----" >> "$OUT"
done
echo "ALL DONE $(date +%H:%M:%S)" >> "$OUT"
