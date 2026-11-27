#!/bin/bash
# 全新一轮（fresh base）：用改完的契约从头跑。
#
# 2026-11-22 晚：加**基础设施失败自动重试**。实测 api.deepseek.com 短暂不可达
# （3 次尝试 ≈6 秒）把一整轮打死，那轮 fuzz 已跑 65 分钟、7 个 artifact 全废。
# 现在：LLM 重试默认 6 次（约 60 秒窗口），且整轮 llm/infra 失败会自动续跑
# （最多 3 次，每轮之间等 60 秒）。真·数据错误（配置/编译）不会重试。
cd /home/wlk/fuzz-all-in-one || exit 1
NOTE=/tmp/heif.log
B=/home/wlk/runs/libheif-v15
mkdir -p "$B"
if pgrep -f "faio campai[g]n" > /dev/null 2>&1; then
  echo "[heif15] $(date +%H:%M:%S) 已有 campaign 在跑，跳过" >> "$NOTE"; exit 0
fi
source scripts/llm-env.sh 2>/dev/null || true
export FAIO_STALL_SECS=7200 FAIO_SEED_ACCEPT_SECS=180 FAIO_HEARTBEAT_STALE_SECS=7200
export FAIO_COVERAGE_TIMEOUT_SECS=1800
unset FAIO_GLOBAL_FORK 2>/dev/null || true
export FAIO_FUZZ_RSS_MB=1500
export FAIO_SEED_DIR=/home/wlk/targets/libheif/fuzzing/data/corpus
export FAIO_SEED_EXTRA_MAX=300
export FAIO_ROUND_TIMEOUT_SECS=43200
export FAIO_AGENT_MAX_TOKENS=16384
export FAIO_LLM_RETRIES=6

for try in 1 2 3; do
  echo "[heif15] 第 ${try} 次尝试 $(date +%H:%M:%S) k=4 slices=24 fuzz=14400s 无 token 上限" >> "$NOTE"
  ./target/release/faio campaign \
    --crate libheif --src /home/wlk/targets/libheif --base "$B" --lang c \
    --k 4 --fuzz-secs 14400 --slices 24 \
    --agent-epochs 14 --manager-epochs 6 --max-round-tokens 0 \
    >> "$B.log" 2>&1
  rc=$?
  echo "[heif15] 第 ${try} 次退出 rc=$rc $(date +%H:%M:%S)" >> "$NOTE"
  [ "$rc" -eq 0 ] && exit 0
  # 只对"基础设施类"失败重试（LLM 网络 / 超时）；其它错误（配置/编译/状态）直接退出
  last=$(tail -40 "$B.log" | grep -oE 'state error: [^\n]*|llm error: [^\n]*' | tail -1)
  echo "[heif15] 失败原因: ${last:-unknown}" >> "$NOTE"
  case "$last" in
    *"LLM 失败"*|*"llm error"*|*"没有任何输出增长"*|*"子命令超时"*)
      echo "[heif15] 基础设施类失败 → 60 秒后重试" >> "$NOTE"
      sleep 60
      ;;
    *)
      echo "[heif15] 非基础设施类失败 → 不再重试" >> "$NOTE"
      exit "$rc"
      ;;
  esac
done
echo "[heif15] 三次都失败，放弃 $(date +%H:%M:%S)" >> "$NOTE"
exit 1
