# FUZZ-ALL-IN-ONE

FUZZ-ALL-IN-ONE 是一个面向本地源码的覆盖率引导模糊测试框架，用 Rust 实现。它在单机上编排测试轮次，把 harness（测试入口）的构建、libFuzzer 执行、覆盖率采集和崩溃记录串成一条流水线。轮次状态和报告保存在本地，便于检查运行进度和审阅结果。

项目的轮次编排参考了 FuzzAgent。项目最初面向 Rust（`cargo-fuzz`），当前重心在 C/C++（Clang + libFuzzer）；两条后端共享同一套编排核心，Rust 侧仍在补齐最新机制。大语言模型负责提出测试入口、种子和覆盖率引导建议。构建、执行、覆盖率计算和结果分类由本地工具与程序规则完成。

> 完整项目说明（架构、一轮生命周期、核心机制、设计哲学、真实证据、讲法与局限）：[`docs/PROJECT-OVERVIEW.md`](docs/PROJECT-OVERVIEW.md)。

## 主要能力

- **语言适配。** Rust 路径使用 `cargo-fuzz` 和 libFuzzer。C/C++ 路径使用 Clang、libFuzzer 和 AddressSanitizer，具体可用性取决于目标项目的构建方式、依赖和可调用接口。
- **并行轮次。** 同一轮可以执行多个 harness，并分别记录执行量、覆盖率、崩溃和失败状态。
- **覆盖率分析。** 覆盖档案按项目、模块、文件、API、函数和分支组织。跨轮比较复用已建立的目标级覆盖率分母，以维持统计口径。
- **持久化与恢复。** 多轮运行将轮次状态写入工作目录。恢复时根据完成标记、轮次状态和目标源码身份决定可跳过的轮次。
- **结果审阅。** 轮次报告、覆盖率档案和发现账本保留各自的数据。候选条目及其证据可供人工复核。

## 快速开始

在 Linux 或 WSL2 中准备 Rust nightly、Cargo 和系统 C 工具链（含链接器），然后在终端运行以下命令。CLI 在 WSL2 上完成了构建验证。

```bash
git clone https://github.com/wlk-worker/fuzz-all-in-one.git
cd fuzz-all-in-one
cargo build --locked -p faio-cli
cargo run --locked -p faio-cli -- --help
```

Cargo 包名是 `faio-cli`，可执行文件名是 `faio`。使用默认 Cargo 构建目录时，调试版本位于 `target/debug/faio`。

### 离线组件测试

以下测试覆盖领域契约、磁盘状态、覆盖率处理和内存测试替身。它们可以在无模型凭证的环境中运行，Cargo 依赖缓存齐备时可加 `--offline`。

```bash
cargo test --locked -p faio-core -p faio-store -p faio-cov -p faio-testkit
```

## 如何阅读运行产物

多轮运行在同一个工作目录下保存跨轮汇总，每轮使用 `rN/` 子目录。失败或降级的轮次可能只生成部分文件。

| 相对路径 | 内容 |
| --- | --- |
| `report.md` | 跨轮汇总，包括轮次状态、模型用量和覆盖率。 |
| `findings-report.md` | 供人工审阅的汇总，按证据分类整理发现。 |
| `rN/round_report.md` | 单轮执行概览，包括 harness 结果、异常和模型用量。 |
| `rN/round_verdict.json` | 机器可读的轮次判定。 |
| `rN/campaign_round_complete.json` | 多轮驱动器记录的完成标记，供恢复时读取。 |
| `rN/attribution.md` | 按并行执行单元记录的运行统计。 |
| `rN/coverage/` | 覆盖率档案，包括生成后的 `denominator.json`。 |
| `rN/findings.md` | 当轮发现账本，保留分类和证据摘要。 |

查看结果时，可从 `report.md` 定位轮次，再用 `round_report.md` 和覆盖率档案确认哪些执行单元获得了有效测量。候选项的影响和归属需要结合账本中的证据审阅。

## 仓库结构

| Crate | 职责 |
| --- | --- |
| [`faio`](crates/faio-cli) | 命令行参数、语言选择、多轮运行和报告汇总。 |
| [`faio-agents`](crates/faio-agents) | 轮次编排、语言工具适配、harness 校验及结果分类。 |
| [`faio-core`](crates/faio-core) | 领域类型、状态机和跨 crate 接口。 |
| [`faio-exec`](crates/faio-exec) | 子进程执行、并发调度、超时回收和执行统计。 |
| [`faio-cov`](crates/faio-cov) | LCOV 和 LLVM 覆盖率解析、覆盖档案和缺口统计。 |
| [`faio-store`](crates/faio-store) | 文件布局、原子写入、事件日志和恢复索引。 |
| [`faio-llm`](crates/faio-llm) | OpenAI 兼容模型客户端、调用计数及响应录制和回放。 |
| [`faio-testkit`](crates/faio-testkit) | 供离线测试使用的确定性内存替身。 |

- 语言适配的接口与构建系统设计见 [C/C++ 语言适配的架构评估](docs/2026-11-13-c-cpp-extension-architecture.md)。
- 原子写入、轮次提交与恢复约定见 [文件状态和测试替身设计](docs/acceptance-faio-store.md)。
- 构建缓存和运行产物的存储说明见 [WSL2 磁盘预算与产物管理](docs/disk-budget-wsl2.md)。

## 运行边界

FUZZ-ALL-IN-ONE 用于测试你拥有或获准测试的源码。目标构建脚本、harness 和本地工具以启动 FUZZ-ALL-IN-ONE 的用户权限执行。工作目录用于组织文件，操作系统级隔离由运行环境提供。接入模型服务时，模型请求可能包含源码片段、构建诊断和覆盖率摘要。

## 贡献

欢迎提交 Issue 或 Pull Request。报告 FUZZ-ALL-IN-ONE 自身的问题时，请附上操作系统、工具链版本、仓库提交号、失败阶段和脱敏日志。提交覆盖率、调度或状态恢复的变更时，请说明验证方式。

## 许可证

项目的许可证声明为 `MIT OR Apache-2.0`，见 [Cargo 工作区元数据](Cargo.toml)。当前仓库尚未附带独立的许可证文本。
