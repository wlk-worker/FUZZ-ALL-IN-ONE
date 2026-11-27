#!/bin/bash
# 系统体检：用 preset=smoke（k=8, 60s/槽）在埋了 3 类缺陷的玩具目标上跑一轮。
# 目的不是"挖洞"，而是回答两个问题：
#   Q1 管线能不能从头跑到尾不崩（build/harness/exec/coverage/verdict）
#   Q2 埋进去的缺陷能不能被机械抓到（ASan 栈溢出 / UAF / 整数溢出→越界）
cd /home/wlk/fuzz-all-in-one || exit 1
B=/home/wlk/runs/smoke-target
NOTE=/tmp/smoke.log
mkdir -p "$B"
rm -f "$B.log"
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_LLM_RETRIES=6
export FAIO_SILENCE_SECS=1800
export FAIO_COVERAGE_TIMEOUT_SECS=900
export FAIO_HOT_CORPUS=0          # 不做体积收敛（上一轮已验证有害）
export FAIO_SEED_EXTRA_MAX=50
echo "[smoke] 启动 $(date +%H:%M:%S) preset=smoke" >> "$NOTE"
./target/release/faio campaign \
  --crate smoke --src /home/wlk/targets/smoketarget --base "$B" --lang c \
  --preset smoke --max-round-tokens 3000000 \
  >> "$B.log" 2>&1
rc=$?
echo "[smoke] 退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
exit "$rc"
