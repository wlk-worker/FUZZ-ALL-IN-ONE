# Rust FuzzAgent 复刻规格

来源：`~/FuzzAgent` 逐行阅读（`main.py`、`src/agents/base_agent/agent.py`、`src/agents/ManagerAgent/{agent,prompt}.py`、7 个子 agent 的 `agent.py`、`src/tools/*/config.yaml`、`config.yaml`、`src/utils/config.py`、`src/planning/*`、`src/tools/APIToolCall.py`）。

本文件的目标：**把 FuzzAgent 的流程和思想原样搬到 Rust**，而不是另做一个"受启发"的系统。凡是我自己的发明，都标注为【偏差】并说明原因。

---

## 0. 一句话概括它的思想

> 把 fuzzing 当成一个**由文件系统状态驱动的状态机**：Manager 是纯 LLM 调度器，它唯一能做的动作是"观察状态"和"派活"；七个专家 agent 各自持有独立上下文和独立工具白名单，各干一件事，靠**产物是否出现**来判定干完没有。agent 想提前 `exit` 会被拒绝。

三个不可动摇的支点：

1. **Manager 不做实事**。它的工具是 `open/goto/scroll_up/scroll_down/observe_current_states/bash/send_agent_task`——**没有 `exit`**，也没有任何写/编译/跑 fuzz 的能力。
2. **派活是同步阻塞的**。`send_agent_task` → `agent.run(task)` → 返回后立刻重新 `observe_current_states`，把"这个 agent 干完后的新状态"一起塞回 observation。
3. **完成判据是文件系统**。BuilderAgent 要求至少调过一次 `run_and_check_build_script` 且之后没再改过 build 脚本；CoverageAnalyzerAgent 要求本轮新生成了 `harness_<id>_guidance.md`。不满足就 `continue`，不让你走。

---

## 1. 主循环

`main.py`：

```python
manager = ManagerAgent(agent_addresses=get_agent_addresses())
user_input = INITIAL_INPUT_MESSAGE      # 硬编码："The source code of my library is located at $SRC..."
while True:
    manager.run(user_input)
```

- 人只提供一件事：**`$SRC` 源码在哪**。之后零交互。
- `benchmark/run.sh <target>` 起 detached Docker，默认 24h。
- Manager 无 `exit` 工具，所以外层 `while True` 永不结束，靠外部杀容器。

---

## 2. BaseAgent 循环语义（`base_agent/agent.py`）

每个 agent 一次 `run(input_msg)`：

1. `messages = [system, user(input_msg)]`，独立历史（`HistoryProcessor`）。
2. `register_agent_pre_call()` —— 子类钩子，在第一次 LLM 调用**之前**注入提醒/状态。
3. 循环，最多 `MAX_AGENT_EPOCHS`（默认 100，可用环境变量覆盖）：
   - `query_llm(messages, tools=self.tools, tool_choice="auto")` —— **OpenAI 原生 function calling**。
   - `TokenLenWillExceed` → `handle_token_will_exceed`：注入紧急消息，要求模型立刻总结并用 `exit` 退出；`epoch += 1` 继续。
   - `TokenLenExceed` → 强制终止。
   - `tool_call.function_call == "send_agent_task"` → `handle_agent_action()`（仅 Manager 覆写）。
   - `== "exit"` → 若 `is_force_exit(arguments)` 则直接退出；否则 `is_agent_task_completed()` 为假就 `continue`（**拒绝退出**），为真才退出。
   - 其他 → `execute_tool_calling(tool_call)` → ACI 执行。
   - 每次工具调用后注入：
     ```
     <TOOL_CALL>
     system$ {COMMAND}
     </TOOL_CALL>

     <OBSERVATION>
     {OBSERVATION}
     </OBSERVATION>
     (Open file: {OPEN_FILE})
     (Current directory: {WORKING_DIR})
     (SRC: ...) (OUTPUT: ...)

     **ACTION PLANNING**: ...
     ```
   - 每轮结束再注入 `NEXT_ACTION_PLANNING_PROMPT`（要求 Reasoning / Thought / Action 三段）。
   - 任何异常 → 把 `Error: {type} {msg}\n{traceback}` 塞回历史继续（不中断 agent）。
4. 退出后 `PROJECT_VMS.create_snapshot(agent_name)` —— **每次 agent 运行结束都打快照**（返回 id + hash）。

系统提示 = `format_system_prompt()` + `RESPONSE_FORMAT_PROMPT`（Reasoning/Thought/Action 格式约束）。

---

## 3. 七个 agent：白名单与退出判据

| agent | 工具白名单 | `is_agent_task_completed()` |
|---|---|---|
| **BuilderAgent** | find_file, search_file, search_dir, write_file, open, goto, edit, scroll_up, scroll_down, **run_and_check_build_script**, search_web, bash, exit | ① 至少一次 `run_and_check_build_script`；② 最后一次 build 之后不得出现 `edit`/`write_file`（防止改完不重建） |
| **DictionaryAgent** | find_file, search_file, search_dir, write_file, open, goto, edit, scroll_up, scroll_down, **validate_dictionary_file**, **track_web_retrieve_progress**, search_web, exit, bash | `cache/dictionary_progress.json` 存在，且无 `incomplete` 项 |
| **SeedAgent** | 同上（无 `validate_dictionary_file`） | `cache/seed_progress.json` 存在，且无 `incomplete` 项 |
| **HarnessAgent** | find_file, search_file, search_dir, write_file, open, goto, edit, scroll_up, scroll_down, **compile_and_check_harness**, search_web, exit, bash | ① 至少一次 `compile_and_check_harness`；② 最后一次 compile 之后不得出现 `edit`/`write_file` |
| **FuzzerExecutorAgent** | find_file, search_file, search_dir, write_file, open, goto, edit, scroll_up, scroll_down, **run_fuzz_target**, exit, bash | 默认 `True`（不覆写）。另有 `forbiden_fuzzer_run()` 正则拦截 `/fuzzer ` 直接调用 |
| **CoverageAnalyzerAgent** | open, goto, scroll_up, scroll_down, find_file, **show_overview/show_module/show_file/show_api/show_func/show_branch_blocker_code_coverage**, **call_chain_analysis**, **generate_coverage_guidance_report**, exit, bash | 本轮 `coverage_guidance/` 下新增 `harness_*_guidance.md`。否则提醒"你还没生成引导报告"并拒绝退出 |
| **CrashAnalyzerAgent** | find_file, search_file, search_dir, open, goto, edit, write_file, scroll_up, scroll_down, **crash_artifact_analysis**, **crash_debugger**, **generate_crash_report**, exit, bash | 默认 `True` |

**关键设计点**：`CoverageAnalyzerAgent` 的白名单里**没有 `write_file`/`edit`**——它物理上改不了源码或 harness，只能读和生成 guidance 报告。读写分离靠白名单，不靠代码检查。

另外：
- `CoverageAnalyzerAgent.register_agent_pre_call()`：若所有 fuzzer 都不在 `PLATEAU` 状态，设 `can_return_early=True`，注入"直接退出并报告"的提醒，`is_agent_task_completed()` 立即返回 True。`register_agent_post_call()` 把新生成的 guidance 文件路径拼进 exit_reason，Manager 拿到后据此派 HarnessAgent。
- `DictionaryAgent`/`SeedAgent` 的 `register_agent_pre_call()`：若上次留下 `incomplete` 项目，注入"继续把没做完的做完"的提醒。

---

## 4. Manager 的状态机（`ManagerAgent/prompt.py` 的 Workflow Logic）

```
STATE: INITIALIZATION (产物缺失)
  build/ 缺失       → BuilderAgent
  dictionary/ 缺失  → DictionaryAgent
  seeds/ 缺失       → SeedAgent

STATE: HARNESS GENERATION
  没有任何 harness        → HarnessAgent（主 API 入口）
  覆盖率进入平台期        → CoverageAnalyzerAgent 找 gap，然后 HarnessAgent 照着 gap 写

STATE: EXECUTION
  新 harness 未编译       → HarnessAgent（编译 & 插桩模式）
  已编译但没在跑          → FuzzerExecutorAgent

STATE: ANALYSIS
  发现新 crash            → CrashAnalyzerAgent
  一轮 fuzzing 结束       → CoverageAnalyzerAgent
```

Manager 的三条禁令（写进 prompt）：不做实事、不猜文件名、不重复派同一个活。
`register_agent_pre_call()` 自动执行 `observe_current_states`（timeout 120s，200 行）注入现状；`handle_agent_action()` 派活后再次观察并拼回。

`DISABLE_COVERAGE_GUIDANCE=1` 时可整套摘掉 CoverageAnalyzerAgent（用于消融实验）。

---

## 5. 工具清单（33 个，含超时）

| 分组 | 工具 | 超时 |
|---|---|---|
| file（12） | `open` / `write_file` / `goto` / `scroll_up` / `scroll_down` / `edit` / `undo_edit` / `write_bin_to_file` / `search_dir` / `search_file` / `find_file` | 30s |
| file | `search_web`（检索 oss-fuzz 仓库的 `projects/`） | 60s，输出 1500 行 |
| utils（3） | `bash`（明确要求优先用文件工具而非 cat/find） | 120s |
| utils | `send_agent_task(agent_name, task_description)` | — |
| utils | `exit(exit_reason, force)` | — |
| builder（1） | `run_and_check_build_script(script_path)`，产出 basic/sanitizer/coverage 三套 | **7200s** |
| harness（1） | `compile_and_check_harness(harness_id, extra_flags?)` | **1200s** |
| fuzzer（1） | `run_fuzz_target(fuzzer_id)`，自动加载语料+字典 | **3900s** |
| coverage（8） | `show_overview_code_coverage` / `show_module_code_coverage(path,page)` / `show_file_code_coverage(page)` / `show_api_code_coverage(page)` / `show_func_code_coverage(page,search_func?)` / `show_branch_blocker_code_coverage` / `call_chain_analysis(target_func)` / `generate_coverage_guidance_report(harness_id, content)` | 1200s（最后一个 10s） |
| analysis（5） | `observe_current_states` | 120s |
| analysis | `harness_minimizer(fuzzer_id)` | 1200s |
| analysis | `crash_artifact_analysis(fuzzer_id, crash_artifact_path)` | 60s |
| analysis | `crash_debugger(fuzz_target_binary, crash_artifact_path, gdb_commands, reset?)` —— **有状态 GDB 会话**，维护历史命令 | 120s |
| analysis | `generate_crash_report(fuzzer_id, artifact, triage∈{library-bug,harness-bug}, content)` | 10s |
| dictionary（2） | `validate_dictionary_file(path)` / `track_web_retrieve_progress(task_kind, action, project_names)` | — |

**超时白名单**：`CMD_TIMEOUT_WHITELIST = ["run_and_check_build_script", "run_fuzz_target"]`，即 7200 / 3900 秒，其余命令 5400s 上限。`run_fuzz_target` 的 docstring 明确警告：绕过它直接起 fuzzer 会因不在白名单里被极短超时杀掉。

---

## 6. 产物布局（`$OUTPUT`）

```
$OUTPUT/
├── build/
│   ├── build.sh            # 构建自动化脚本
│   ├── basic/              # LibFuzzer 引擎插桩
│   ├── sanitizer/          # Sanitizer 插桩
│   └── coverage/           # 覆盖率插桩
├── dictionary/
├── seeds/
├── harnesses/
│   └── harness_<id>.cpp
├── fuzzers/
│   └── fuzzer_<id>/
│       ├── fuzzer            # 可执行体
│       ├── fuzzer_cov        # 覆盖率插桩版
│       ├── fuzzing_corpus/
│       ├── crashes/
│       └── logs/
├── coverage_guidance/
│   └── harness_<id>_guidance.md
└── crash_reports/
```

`harness_<id>` 与 `fuzzer_<id>` **ID 对应**。

---

## 7. 关键参数

| 参数 | 值 | 来源 |
|---|---|---|
| `WINDOW` | 100（文件导航窗口行数，不超过 CMD_OUTPUT_LINES） | config.yaml |
| `CMD_OUTPUT_LINES` | 225 | config.yaml |
| `MAX_OUTPUT_CHARACTERS` | 100000（≈10k tokens） | config.yaml |
| `COMPILER_OUTPUT_LINES` | 20 | config.yaml |
| `WHITELIST_CMD_TIMEOUT` | 5400 | config.yaml |
| `FUZZER_CHECK_TIMEOUT` | 10 | config.yaml |
| `DISABLE_COVERAGE_GUIDANCE` | 0 | config.yaml |
| `OVERLAP` | 2 | config.yaml，编辑器窗口重叠行 |
| `MAX_AGENT_EPOCHS` | 100（Manager 硬编码 100） | config.py |
| `MAX_TOKEN_LEN` | 1000000 | config.py（我们踩过这个坑：100000 会死循环） |
| `REMINDER_TOKEN_RATIO` | 0.8（到 80% 就提醒总结退出） | config.py |
| `LLM_TEMPERATURE` | 0.6 / top_p 0.9 / top_k 20 | config.py |
| `LLM_REPLY_TIMEOUT` | 600s（可设 None 无限） | config.py |

---

## 8. Rust 化映射

| FuzzAgent | Rust 版 | 备注 |
|---|---|---|
| `$SRC`（C 库） | crate 根目录 | 同一套 |
| `build/build.sh` + basic/sanitizer/coverage | 生成 `build/build.sh`，内部三次 `cargo +nightly fuzz build --sanitizer={none,address,...}` | 三套插桩语义保持不变 |
| `harnesses/harness_<id>.cpp` | `fuzz/fuzz_targets/harness_<id>.rs` | 需同步写入 `fuzz/Cargo.toml` 的 `[[bin]]` |
| `compile_and_check_harness` | 编译该 target，回传编译器诊断 | 定时 1200s |
| `run_fuzz_target(fuzzer_id)` | 起多实例 libFuzzer 进程（复用现有 `faio-exec`） | 3900s |
| llvm-cov 六级 | 复用 `faio-cov`，补齐 module / api / branch_blocker | 现有只有 file/function 级 |
| `call_chain_analysis` | 需要构造调用图 | 待定实现（FuzzAgent 用 header_analysis） |
| `crash_debugger`（GDB） | `rust-gdb` / `gdb --args`，同样是有状态会话 | 用 `script` 风格非 PTY |
| `harness_minimizer` | delta-debugging：删语句直到不再复现 | |
| `search_web`（oss-fuzz） | **【偏差】** 换成 crates.io 仓库 + 已有 `fuzz/` 目录检索 | Rust 生态不在 oss-fuzz 主流里 |
| `track_web_retrieve_progress` | 原样 | |
| `PROJECT_VMS.create_snapshot` | 【偏差】用现有 `faio-store` 的 `COMMIT` 原子状态替代 | 目的相同（可回滚/可续跑），机制不同 |

### 必须解决的六个差异

1. **原生 function calling**：现有 `faio-llm` 只有纯文本 completion，必须加 `tools` / `tool_calls` / `tool_call_id`，否则整个循环语义对不上。
2. **`exit` 拒绝机制**：`is_agent_task_completed()` 必须在 Rust 里是 agent 自己的方法，看的是**工具调用历史 + 文件系统**。
3. **agent 快照**：每次 agent 跑完要留一个可回滚的状态点。
4. **《TOOL_CALL>/<OBSERVATION> 模板**：注入格式必须一致，否则模型行为会漂。
5. **Rust harness 注册**：`fuzz/Cargo.toml` 的 `[[bin]]` 必须由 `compile_and_check_harness` 自动维护。
6. **CoverageAnalyzerAgent 只读**：白名单照抄，不给 `write_file`/`edit`。

---

## 9. 实现顺序

| 阶段 | 内容 | 验收 |
|---|---|---|
| **R0** | `faio-llm` 支持原生 function calling（tools/tool_calls/tool_call_id） | 离线脚本化 client 跑通一次 tool call 往返 |
| **R1** | `BaseAgent` 等价物：独立历史、pre/post call 钩子、`exit` 拒绝、token 两级处理、工具白名单 | 用假 LLM 验证"拒绝退出"和"token 提醒"两条路径 |
| **R2** | 33 个工具中的 Rust 子集：12 文件工具 + bash + exit + observe_current_states + 3 个 Rust 专用（build/compile/run_fuzz） | 每个工具有单测；`run_fuzz_target` 能真跑起多实例 |
| **R3** | 7 个 agent（白名单 + exit 判据逐条照搬）+ Manager 状态机 prompt | 空 crate 上从零走完 INITIALIZATION→EXECUTION 一轮 |
| **R4** | 覆盖率六级 + `call_chain_analysis` + `generate_coverage_guidance_report` | 能产出 guidance 文件并被 HarnessAgent 消费 |
| **R5** | crash 线：artifact 分析、minimizer、有状态 debugger、triage 报告 | 构造一个 crate-bug 和一个 harness-bug，triage 判对 |

**不在本规格内**：第二个语言。Rust 走通 R0–R5 之前不碰。

---

## 10. 尚未读、可能改变结论的部分

诚实清单，避免又凭印象下判断：

- `src/utils/aci.py`（941 行）—— 工具执行的真正实现，包括窗口/滚动/编辑备份语义
- `src/utils/vms.py`（246 行）—— 快照系统
- `src/memory/history_processor.py`（149）+ `summarizer.py`（305）—— 上下文压缩策略
- `src/tools/coverage/bin/*`（6 级覆盖率、`call_graph_analysis.py` 195 行、`header_analysis.py` 626 行）
- `src/tools/analysis/bin/gdb_json_debugger.py`（138）、`project_utils.py`（804）
- 7 个 agent 的 prompt 全文（HarnessAgent 691 行最长）—— 白名单和判据已确认，但 SOP 细节（怎么写 harness、怎么读 gap）在 prompt 里
- `interfaces.md` 全文（478 行）
- `EXCEED_TOOL_CALL_TIMES` 提示文本存在，但我在 `base_agent` 里没找到调用点，待确认

---

## 11. 【实现偏差】7 个"专家"里只有 3 个是 LLM 会话

产品实现（`crates/faio-agents`）与本文档第 3 节的结构对应关系：

| 位置 | 形态 | 为什么 |
|---|---|---|
| HarnessAgent / CoverageAnalyzerAgent | **LLM 会话**（独立上下文 + 工具白名单 + 产物门） | 需要读源码、写 harness、读覆盖缺口，LLM 有不可替代的作用 |
| SeedAgent | **LLM 会话** | 种子是「按 harness 字节协议编码的操作序列」，必须先读懂解码逻辑；LLM 读 harness 源码批量生成，再由真实二进制验证（崩掉的删除） |
| BuilderAgent | **确定性组件**（`cargo fuzz init` + `cargo fuzz build`） | 构建命令是固定的；让模型"构建"只会引入随机失败 |
| DictionaryAgent | **确定性组件**（从源码常量/panic 站点生成 dict） | 词典是源码里的字面量，机械穷举即可 |
| FuzzerExecutorAgent | **确定性组件**（直接调 `campaign_set` 跑 fuzz） | 执行是进程管理 + 日志解析，不需要模型；仓库里保留的 prompt 是死代码 |
| CrashAnalyzerAgent | **确定性组件**（3 次重放 + panic 表机械三分类） | 判定必须有机械锚点，交给 LLM 会制造"看起来像"的结论 |

结论：Manager 仍然只观察状态、只派活；目录门控、K 路并发、产物判据全部保留。
7 个位置里 3 个是 LLM 会话、4 个是确定性组件；后者是刻意的产品取舍，不是没实现。
如果要求更多位置由 LLM 承担（例如 Crash 的归因），需要单独评估可靠性/成本。

### 统一输入协议（不自研）

所有 harness 的输入解码统一用 Rust Fuzzing Authority 的 **`arbitrary::Unstructured`**
（cargo-fuzz/libFuzzer 生态标准，`cargo-fuzz` 模板本身也依赖 `arbitrary`）。
`compile_and_check_harness` 自动把 `arbitrary` 依赖注入 `fuzz/Cargo.toml`，并生成
`fuzz_target!` 入口层；agent 只写 `pub fn harness(u: &mut arbitrary::Unstructured)`。
协议正确性由类型系统保证（body 里没有 `data`，写 `data[i]` 编译不过），不再依赖字符串检查。
理由：自己发明帧格式会重造轮子，且各 harness 协议不一致时，种子/语料无法跨 harness 复用；
`arbitrary` 提供经过广泛验证的长度前缀、边界处理与越界 `Err` 语义。
