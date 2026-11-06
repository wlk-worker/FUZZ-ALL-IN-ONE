# RustFuzz

在单台个人电脑上跑的 Rust 自动化 fuzzing 系统。

流程参考 FuzzAgent（Manager + 子 agent + 文件系统状态机 + 覆盖率驱动的 harness 演化），
工具链换成 Rust 自己的（cargo-fuzz / libFuzzer），
并针对 FuzzAgent 已暴露的缺陷（token 空转、单实例 fuzz、覆盖率饱和误判、pty 死锁等）做了修正。

## 设计原则

1. **完全非交互**：一条命令跑到底，所有判断内置，产出 `report.md`。
2. **断电可续**：状态 = 文件系统 + `COMMIT` 标记，任何阶段可中断后 `resume`。
3. **语言可换**：语言相关逻辑收进 `LanguageAdapter`，Rust 是第一个实现。
4. **不破坏性删除**：只归档，不删既有产物。

## 结构

| crate | 职责 |
|---|---|
| `ff-core` | 领域类型、状态机、错误分类（零 I/O） |
| `ff-store` | 磁盘布局、原子提交、resume 索引 |
| `ff-exec` | 唯一能起子进程的层：编译池、fuzz 池、进程组回收 |
| `ff-cov` | 覆盖率解析与缺口计算 |
| `ff-llm` | LLM 客户端（带 Replay/Record 供离线测试） |
| `ff-agents` | Manager 判定表 + 各专项 agent |
| `ff-cli` | `run` / `resume` / `status` |
| `ff-testkit` | 内存 fake，确定性跑 N 轮 |

## 构建

```bash
cargo build
cargo test
```

target 目录请指向 /tmp（见 PROGRESS.md 的坑位说明）。

## 状态

见 `PROGRESS.md`。
