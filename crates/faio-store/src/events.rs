//! append-only 事件日志（`events.jsonl`）。
//!
//! 一行一个 JSON 对象，只追加不修改。断电可能留下末尾半行，读取时容忍并跳过；
//! 中间的坏行则视为状态损坏并报错。

use faio_core::error::{FuzzForgeError, Result};
use faio_core::state::Stage;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// 一条事件。
///
/// 由 [`Event::new`] 自动填当前时间；测试里用 [`Event::at`] 填固定时间以保证可复现。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// RFC 3339 时间戳。
    pub ts: String,
    /// 事件类型，自由文本（例如 `round_started`、`commit`）。
    pub kind: String,
    /// 人类可读消息。
    pub message: String,
    /// 关联阶段；序列化时缺省不写。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<Stage>,
    /// 结构化附加数据；缺省为 `null`。
    #[serde(default)]
    pub data: serde_json::Value,
}

impl Event {
    /// 用当前时间创建事件。
    pub fn new(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ts: crate::now_rfc3339(),
            kind: kind.into(),
            message: message.into(),
            stage: None,
            data: serde_json::Value::Null,
        }
    }

    /// 用固定时间创建事件（测试 / 回放用）。
    pub fn at(
        ts: impl Into<String>,
        kind: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            ts: ts.into(),
            kind: kind.into(),
            message: message.into(),
            stage: None,
            data: serde_json::Value::Null,
        }
    }

    /// 关联到某个阶段。
    pub fn with_stage(mut self, stage: Stage) -> Self {
        self.stage = Some(stage);
        self
    }

    /// 附加结构化数据。
    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = data;
        self
    }
}

/// 追加一行事件（自动补 `\n`）。
///
/// 使用 `O_APPEND` 单次写入，多个写者并发追加时每行保持完整；随后 `sync_data`
/// 保证内容落盘。文件首次创建时会同步父目录。
pub fn append(path: &Path, event: &Event) -> Result<()> {
    append_json_line(path, event)
}

/// 把任意可序列化值作为一行 JSON 追加到文件。
pub fn append_json_line<T>(path: &Path, value: &T) -> Result<()>
where
    T: Serialize + ?Sized,
{
    let parent = path.parent().ok_or_else(|| {
        FuzzForgeError::state(format!("events 路径没有父目录: {}", path.display()))
    })?;
    fs::create_dir_all(parent).map_err(|e| FuzzForgeError::io(parent, e))?;

    let existed = path.exists();
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| FuzzForgeError::io(path, e))?;
    file.write_all(&line)
        .map_err(|e| FuzzForgeError::io(path, e))?;
    file.sync_data().map_err(|e| FuzzForgeError::io(path, e))?;
    drop(file);

    if !existed {
        crate::atomic::sync_dir(parent)?;
    }
    Ok(())
}

/// 读取全部事件；文件不存在返回空表。
///
/// 末尾未写完的半行（崩溃/正在追加时读取）会被跳过并记一条 warn；
/// 中间出现坏行返回 [`FuzzForgeError::State`]。
pub fn read(path: &Path) -> Result<Vec<Event>> {
    match fs::read_to_string(path) {
        Ok(text) => parse_lines(&text, path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(FuzzForgeError::io(path, e)),
    }
}

fn parse_lines(text: &str, path: &Path) -> Result<Vec<Event>> {
    let lines: Vec<&str> = text.lines().collect();
    let last_non_empty = lines.iter().rposition(|line| !line.trim().is_empty());
    let mut events = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Event>(line) {
            Ok(event) => events.push(event),
            Err(_) if Some(idx) == last_non_empty => {
                tracing::warn!(
                    path = %path.display(),
                    line = idx + 1,
                    "events.jsonl 末尾有一行不完整，已按断电残留跳过"
                );
            }
            Err(e) => {
                return Err(FuzzForgeError::state(format!(
                    "events.jsonl 第 {} 行无法解析 ({}): {}",
                    idx + 1,
                    path.display(),
                    e
                )));
            }
        }
    }
    Ok(events)
}
