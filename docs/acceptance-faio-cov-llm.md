# 验收报告：`faio-cov` / `faio-llm`

- 负责人：b3-cov-llm
- 日期：2026-11-06
- 工作目录：`~/fuzz-all-in-one`（WSL Ubuntu-22.04，ext4）
- 独立构建目录：`CARGO_TARGET_DIR=/tmp/target-b3`
- 契约状态：`faio-core` 与根 `Cargo.toml` **未做任何修改**（仍为 fp 契约 v1）

## 1. 交付物

### `crates/faio-cov`

| 文件 | 内容 |
|---|---|
| `src/lib.rs` | crate 文档、模块导出、`CoverageEngine` 用法示例 |
| `src/lcov.rs` | lcov 文本解析（`SF:` / `FN:` / `FNDA:` / `end_of_record`） |
| `src/llvmcov.rs` | llvm-cov `export` JSON 解析（`data[].functions[].regions[]`） |
| `src/gaps.rs` | 缺口计算与启发式打分、确定性排序 |
| `src/analyzer.rs` | `CoverageAnalyzer` 实现：按 `RawKind` 分派 |

### `crates/faio-llm`

| 文件 | 内容 |
|---|---|
| `src/lib.rs` | crate 文档与公开导出 |
| `src/counter.rs` | `TokenCounter`（`Arc<AtomicU64>`，可克隆共享） |
| `src/openai.rs` | `OpenAiLlmClient`：`/chat/completions`、120s 超时、一次 2s 退避重试、预算闸、响应解析 |
| `src/replay.rs` | `ReplayLlmClient`（离线回放）与 `RecordLlmClient`（响应录制），共用同一 JSON 文件格式 |
| `Cargo.toml` | 新增 `tokio` 直接依赖（仅用于重试退避的 `sleep`；reqwest 内部本来就用 tokio） |

## 2. 复现命令与结果

本会话的 `bash -lc` 不会自动加载 `~/.cargo/bin` 到 `PATH`，因此实际执行形式为：

```bash
cd ~/fuzz-all-in-one
env CARGO_TARGET_DIR=/tmp/target-b3 ~/.cargo/bin/cargo test -p faio-cov -p faio-llm
```

最近一次运行（全绿）：

```text
Running unittests src/lib.rs (faio-cov)
running 19 tests
test result: ok. 19 passed; 0 failed; 0 ignored

Running unittests src/lib.rs (faio-llm)
running 18 tests
test result: ok. 18 passed; 0 failed; 0 ignored

Doc-tests faio_cov
test result: ok. 1 passed; 0 failed
```

合计 **37 个测试（19 + 18）+ 1 个 doctest**，全部离线执行，无任何网络访问。

## 3. 需求对照

### A. `CoverageAnalyzer`

| 需求 | 实现 | 覆盖测试 |
|---|---|---|
| A1 lcov：`SF:` / `FN:` / `FNDA:` / `end_of_record` | 逐行状态机；`FN`/`FNDA` 按名字关联；只有 `FNDA` 没有 `FN` 时行号记 0 但保留函数；没有 `SF:` 的函数行丢弃；同一 `FNDA` 重复出现累加 | `lcov::tests::parses_normal_lcov_sample`、`function_without_fnda_counts_as_zero_hits`、`multiple_fnda_entries_accumulate` |
| A1 llvm-cov JSON：`data[].functions[].regions[]` | region 数组第 5 位（`count`）按函数累加；文件取 region 第 6 位 `file_id` 指向 `files[].filename`；行号取首个 region 起始行；无 region 时回退函数级 `count`；多个 `data` 条目合并 | `llvmcov::tests::parses_llvm_cov_json_sample`、`falls_back_to_function_count_without_regions`、`multiple_data_entries_are_merged` |
| 产出 `CoverageSnapshot`（`functions_total` / `functions_hit` / `functions`） | `parse_lcov` / `parse_llvm_cov_json` 统一构造；`taken_at` 留空（faio-core 零 I/O，不给本 crate 引时钟依赖） | 同上 + `empty_input_yields_empty_snapshot` |
| A2 `gaps(snapshot, limit)`：`hits == 0` → `Gap`；`score` = 同文件已覆盖邻居比例；`callers` 空；`reachable_neighbours` 填同文件 `hits > 0` 的函数名 | `compute_gaps`：`score = 同文件 hits>0 函数名去重数 / 同文件除自己外的函数数`；按 `score` 降序 → 文件 → 行号 → 函数名 的确定性排序；`limit == 0` 返回空 | `gaps::tests::scores_and_sorts_gaps_by_covered_neighbour_ratio`、`score_is_scoped_to_same_file_only`、`respects_limit_and_empty_input`、`dedupes_reachable_neighbour_names` |
| A3 健壮性：畸形行跳过、绝不 panic | 所有解析分支都是 `if let` / `match`；数字解析失败、无逗号、空名字、错误 region 形状均跳过；空输入不是错误（lcov 空文本 / llvm-cov 空文本或空 `data` 返回空快照） | `skips_malformed_lines_without_panicking`、`skips_region_entries_of_wrong_shape`、`keeps_commas_inside_function_names`、`handles_crlf_and_missing_end_of_record`、`invalid_json_is_reported_as_coverage_error` |

### B. `LlmClient`

| 需求 | 实现 | 覆盖测试 |
|---|---|---|
| B1 从 `LlmConfig` 读 base_url / model / max_tokens / temperature；api_key 由调用方注入，绝不写日志/落盘 | `OpenAiLlmClient::new(config, api_key)`；请求级 `max_tokens != 0` 与合法 `temperature` 覆盖配置；`endpoint()` 幂等处理 `/chat/completions` 后缀；手写 `Debug` 把 key 显示为 `<redacted>`；代码中无任何 `tracing` 记录 key / prompt | `rejects_empty_required_config`、`endpoint_does_not_duplicate_suffix`、`body_uses_config_defaults_and_request_overrides`、`debug_does_not_leak_api_key` |
| B2 超时 120 秒；失败重试 1 次（2 秒退避）；仍失败返回 `FuzzForgeError::Llm` | `DEFAULT_TIMEOUT = 120s` 设在 `reqwest::Client::builder()`；失败后 `tokio::time::sleep(2s)` 再发一次；第二次失败包装成 `Llm("重试后仍失败…")`；成功响应才计 token；`max_tokens_per_round` 在发请求前硬拦截 | `retries_once_then_succeeds_against_local_server`（本机临时 HTTP 服务：第一次 500、第二次 200）、`double_failure_returns_llm_error_offline`、`budget_guard_rejects_before_network` |
| B3 累计 prompt/completion token 到原子计数器，暴露 `tokens_used()` | `TokenCounter`（`Arc<AtomicU64>`，`Relaxed` 累加，饱和不溢出）；HTTP 客户端与回放客户端都实现 `tokens_used()` | `counter::tests::accumulates_and_shares_across_clones`、`saturates_instead_of_overflowing`、`replay_accumulates_tokens`、`retries_once_then_succeeds_against_local_server` |
| B4 必须实现 `ReplayLlmClient`（本地 JSON 顺序回放，供无网络单测）与 `RecordLlmClient`（响应写文件） | 回放文件支持 `{"schema_version":1,"responses":[…]}` 与裸数组两种形态；游标耗尽返回 `Llm` 错误；录制端每收到一条响应就原子重写（`.json.tmp` → `rename`），回放端可直接读取录制结果 | `replay_hits_responses_in_order`、`replay_reports_exhaustion`、`replay_accepts_bare_array_and_file`、`replay_rejects_invalid_json`、`record_then_replay_roundtrip`、`flush_writes_empty_recording` |

### 质量要求

- lib 代码零 `unwrap()` / `expect()` / `panic!`：经 grep 审计，所有命中都在 `#[cfg(test)]` 模块内（测试允许）。
- 中文 doc 注释：所有公开类型、函数、常量、模块均有中文文档。
- 至少 8 个单测且全部离线：实际 **37 个单元测试 + 1 个 doctest**；HTTP 相关测试只连 `127.0.0.1` 的临时端口或使用非法 URL，`Replay/Record` 只用本地临时文件，不解析外网域名。
- `cargo test -p faio-cov -p faio-llm` 全绿。

## 4. 关键设计说明

### 4.1 lcov 解析

- 只识别 `SF:`、`FN:line,name`、`FNDA:hits,name`、`end_of_record`；`DA:`、`BRDA:`、`FNF:`、`FNH:` 等忽略。
- `FN`/`FNDA` 用 `split_once(',')` 切分，函数名里的逗号（如 `foo::<A, B>`）不会被切坏。
- 缺少 `end_of_record` 时在下一个 `SF:` 或文件结束时兜底落盘；`FNDA` 重复出现按次数累加。
- 只有 `FNDA` 没有 `FN` 的函数仍会保留（行号 0），避免漏报缺口。

### 4.2 llvm-cov JSON 解析

- 命中数 = 该函数所有 region 的 `count` 之和（饱和加法）。
- 文件路径取首个有效 region 的 `file_id` → `files[file_id].filename`；没有 region 时回退到函数级 `count` 和 `files[0]`。
- 非空但非法 JSON、缺少 `data` 数组 → `FuzzForgeError::Coverage`；空文本 → 空快照。

### 4.3 缺口打分

```text
score = 同文件内 hits > 0 的函数名去重数
        -----------------------------------
        同文件内除该函数自身以外的函数数
```

- 文件隔离：别的文件被覆盖不会给本文件加分。
- 确定性排序：`score` 降序 → 文件路径 → 行号 → 函数名；回放同一快照得到完全一致的列表。
- `callers` 暂时为空（没有调用图，不编造数据）。

### 4.4 LLM 客户端

- 端点：`{base_url}/chat/completions`，若 `base_url` 已带该后缀则不重复拼接。
- 请求体最小集：`model`、`messages`（system 为空时省略）、`max_tokens`、`temperature`。
- 响应解析对结构差异容错：`choices[0].message.content` 支持字符串或 `[{type,text}]` 数组；兼容 `choices[0].text`；缺 `usage` 记 0；`error` 对象转 `Llm` 错误；HTTP 非 2xx 只截取前 512 字符，避免日志膨胀。
- 预算闸：`max_tokens_per_round > 0` 且已用量达到上限时，发请求前直接返回 `Llm` 错误。

### 4.5 录制 / 回放文件格式

```json
{
  "schema_version": 1,
  "responses": [
    { "text": "…", "prompt_tokens": 10, "completion_tokens": 20 }
  ]
}
```

回放也接受裸数组；`RecordLlmClient::flush()` 可在没有响应时写出空序列。录制采用「写临时文件 + rename」的原子替换。

## 5. 安全与约束自检

- `api_key`：构造时由调用方传入，只存内存字段；不参与 `Debug`（显示 `<redacted>`）、不写日志、不写文件、不进 `tracing` 字段。
- 写作用域：只改 `crates/faio-cov/`、`crates/faio-llm/` 与本文档；`faio-core`、根 `Cargo.toml` 未改动。
- 未执行 `git commit`；按规矩只调用 `scripts/request-commit`，状态为 PENDING，等待 Lead 审计。

## 6. 已知限制与需要 Lead 处理的事项

1. **`Cargo.lock` 需要随本轮一起提交**：`faio-llm` 为 `tokio::time::sleep` 增加了直接依赖，且多个并行 builder 同时在改各自 crate 的 manifest，`Cargo.lock` 目前是多人改动叠加的共享文件，不能由本 builder 单独 `request-commit`（会把别人的半成品 manifest 一起 stage）。请 Lead 在审计后统一提交 lockfile。
2. `callers` 为空：缺口打分暂未使用调用图，符合"没有调用图时留空"的要求。
3. `ReplayLlmClient` 的游标是进程内共享状态（`Mutex<usize>`），按调用到达顺序分配；并发调用时顺序不确定，单测均为串行调用。
4. 本机 nightly toolchain 未安装 `rustfmt` / `cargo-clippy` 组件（`cargo fmt`、`cargo clippy` 均报 component not installed），因此未跑格式化与 clippy；代码按 rustfmt 默认风格手工排版。
5. `faio-cov` / `faio-llm` 的 `Cargo.toml` 里原有若干未使用依赖（如 `faio-cov` 的 `tracing`、`faio-llm` 的 `sha2`/`hex`）会触发 cargo 的 `unused dependencies` 警告；为控制改动面未删除，建议后续统一清理。

## 7. 提交请求

```bash
~/fuzz-all-in-one/scripts/request-commit crates/faio-cov \
  "feat(faio-cov): lcov and llvm-cov json ingestion with gap scoring"
~/fuzz-all-in-one/scripts/request-commit crates/faio-llm \
  "feat(faio-llm): openai-compatible client with replay backend"
```

结果：两条请求均为 `PENDING`，等待 Lead 审计（见 `.review/`）。
