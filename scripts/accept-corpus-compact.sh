#!/usr/bin/env bash
# 零 LLM 验收：语料压缩契约（预算 / 续跑 / 不替换语义）。
#
#   ./scripts/accept-corpus-compact.sh [语料目录] [harness 二进制]
#
# 默认用 ~/runs/gpac-v2 的真实产物（r2 的 ASan harness + 共享语料）。
# 只拷 1,500 份语料做样本，不动原产物。
set -euo pipefail

R=${R:-$HOME/runs/gpac-v2}
SRC_CORPUS=${1:-$R/corpus_shared}
BIN=${2:-$R/r2/fuzzers/fuzzer_0001/harness_0001}
N=${N:-1500}
W=${W:-/tmp/acc-corpus-compact}

[ -d "$SRC_CORPUS" ] || { echo "语料目录不存在: $SRC_CORPUS"; exit 1; }
[ -x "$BIN" ] || { echo "harness 不可执行: $BIN"; exit 1; }

echo "== 准备样本（$N 份）=="
rm -rf "$W"; mkdir -p "$W/src"
# 注意：`ls | head` 会因 SIGPIPE 让 pipefail 中止脚本（实测直接就退了），
# 这里临时关掉 pipefail，再用显式循环复制。
set +o pipefail
ls "$SRC_CORPUS" | sort | head -n "$N" > "$W/sample.txt"
set -o pipefail
while IFS= read -r f; do
  cp "$SRC_CORPUS/$f" "$W/src/" || true
done < "$W/sample.txt"
echo "source corpus files: $(ls "$W/src" | wc -l)（测试会拷进工作目录）"

echo "== 运行验收测试（#[ignore] e2e）=="
cd "$(dirname "$0")/.."
FAIO_TEST_MERGE_BIN="$BIN" FAIO_TEST_MERGE_DIR="$W/corpus" \
  FAIO_TEST_MERGE_SRC="$W/src" FAIO_TEST_MERGE_N="$N" \
  cargo test -p faio-agents --test compact_e2e -- --ignored --nocapture --test-threads=1

echo "== 单元契约（纯函数/续跑/交换安全）=="
cargo test -p faio-agents --lib seed::compact
echo "OK：压缩契约验收通过"
