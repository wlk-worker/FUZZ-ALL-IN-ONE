//! 离线回放与录制。
//!
//! - [`ReplayLlmClient`]：从本地 JSON 文件按顺序回放响应，**不联网**；
//!   游标耗尽后返回 [`FuzzForgeError::Llm`]。文件既可以是
//!   `{"schema_version": 1, "responses": [...]}`，也可以是裸数组 `[...]`；
//! - [`RecordLlmClient`]：包装任意 [`LlmClient`]，每收到一条响应就把累计结果
//!   原子写入 JSON 文件（先写 `.tmp` 再 `rename`），之后可直接交给回放客户端。
//!
//! 两者共享 [`TokenCounter`] 语义：回放也会累计 token，便于断言预算行为。

use crate::counter::TokenCounter;
use faio_core::error::FuzzForgeError;
use faio_core::traits::{LlmClient, LlmRequest, LlmResponse};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// 录制文件格式版本。
pub const SCHEMA_VERSION: u32 = 1;

/// 一条被录制的 LLM 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedResponse {
    /// 模型返回的正文。
    pub text: String,
    /// prompt token 数；缺省按 0 处理。
    #[serde(default)]
    pub prompt_tokens: u64,
    /// completion token 数；缺省按 0 处理。
    #[serde(default)]
    pub completion_tokens: u64,
    /// 模型发起的工具调用；缺省为空。
    #[serde(default)]
    pub tool_calls: Vec<faio_core::ToolCall>,
}

impl RecordedResponse {
    /// 从一次真实响应构造录制条目。
    pub fn from_response(response: &LlmResponse) -> Self {
        Self {
            text: response.text.clone(),
            prompt_tokens: response.prompt_tokens,
            completion_tokens: response.completion_tokens,
            tool_calls: Vec::new(),
        }
    }

    /// 还原成 [`LlmResponse`]。
    pub fn to_response(&self) -> LlmResponse {
        LlmResponse {
            text: self.text.clone(),
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
        }
    }

    /// 从一次带工具的响应构造录制条目。
    pub fn from_tool_response(response: &faio_core::ToolResponse) -> Self {
        Self {
            text: response.text.clone(),
            prompt_tokens: response.prompt_tokens,
            completion_tokens: response.completion_tokens,
            tool_calls: response.tool_calls.clone(),
        }
    }

    /// 还原成 [`faio_core::ToolResponse`]。
    pub fn to_tool_response(&self) -> faio_core::ToolResponse {
        faio_core::ToolResponse {
            text: self.text.clone(),
            tool_calls: self.tool_calls.clone(),
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
        }
    }
}

/// 录制文件的外层结构。
#[derive(Debug, Serialize)]
struct Recording {
    schema_version: u32,
    responses: Vec<RecordedResponse>,
}

/// 解析时同时兼容"信封对象"和"裸数组"。
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RecordingWire {
    Envelope { responses: Vec<RecordedResponse> },
    Bare(Vec<RecordedResponse>),
}

/// 顺序回放本地响应的离线客户端。
pub struct ReplayLlmClient {
    responses: Vec<RecordedResponse>,
    cursor: Mutex<usize>,
    tokens: TokenCounter,
}

impl fmt::Debug for ReplayLlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayLlmClient")
            .field("total", &self.responses.len())
            .field("remaining", &self.remaining())
            .field("tokens_used", &self.tokens.get())
            .finish()
    }
}

impl ReplayLlmClient {
    /// 从本地 JSON 文件加载回放序列。
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, FuzzForgeError> {
        let path = path.as_ref();
        let text = fs::read_to_string(path).map_err(|e| FuzzForgeError::io(path, e))?;
        Self::from_json(&text)
    }

    /// 从 JSON 文本加载回放序列。
    pub fn from_json(text: &str) -> Result<Self, FuzzForgeError> {
        let wire: RecordingWire = serde_json::from_str(text)
            .map_err(|e| FuzzForgeError::Llm(format!("回放文件不是合法 JSON: {e}")))?;
        let responses = match wire {
            RecordingWire::Envelope { responses } => responses,
            RecordingWire::Bare(responses) => responses,
        };
        Ok(Self::from_responses(responses))
    }

    /// 直接用内存中的序列构造。
    pub fn from_responses(responses: Vec<RecordedResponse>) -> Self {
        Self {
            responses,
            cursor: Mutex::new(0),
            tokens: TokenCounter::new(),
        }
    }

    /// 序列总条数。
    pub fn len(&self) -> usize {
        self.responses.len()
    }

    /// 序列是否为空。
    pub fn is_empty(&self) -> bool {
        self.responses.is_empty()
    }

    /// 剩余可回放条数。
    pub fn remaining(&self) -> usize {
        match self.cursor.lock() {
            Ok(cursor) => self.responses.len().saturating_sub(*cursor),
            Err(_) => 0,
        }
    }

    /// 已回放响应累计的 token 数。
    pub fn tokens_used(&self) -> u64 {
        self.tokens.get()
    }

    /// 取下一帧；游标耗尽返回 `Llm` 错误。
    fn take_next(&self) -> Result<RecordedResponse, FuzzForgeError> {
        let mut cursor = self
            .cursor
            .lock()
            .map_err(|_| FuzzForgeError::Llm("回放游标锁已中毒".to_string()))?;
        let index = *cursor;
        let recorded = self.responses.get(index).cloned().ok_or_else(|| {
            FuzzForgeError::Llm(format!(
                "回放响应已耗尽（共 {} 条，请求第 {} 条）",
                self.responses.len(),
                index + 1
            ))
        })?;
        *cursor = index.saturating_add(1);
        Ok(recorded)
    }
}

impl LlmClient for ReplayLlmClient {
    fn tokens_used(&self) -> u64 {
        self.tokens.get()
    }

    fn complete(
        &self,
        _req: LlmRequest,
    ) -> impl Future<Output = Result<LlmResponse, FuzzForgeError>> + Send {
        async move {
            let recorded = self.take_next()?;
            self.tokens
                .add(recorded.prompt_tokens, recorded.completion_tokens);
            Ok(recorded.to_response())
        }
    }

    fn complete_tools(
        &self,
        _req: faio_core::ToolRequest,
    ) -> impl Future<Output = Result<faio_core::ToolResponse, FuzzForgeError>> + Send {
        async move {
            let recorded = self.take_next()?;
            self.tokens
                .add(recorded.prompt_tokens, recorded.completion_tokens);
            Ok(recorded.to_tool_response())
        }
    }
}

/// 包装任意客户端，把每次成功响应追加录制到本地 JSON 文件。
pub struct RecordLlmClient<C> {
    inner: C,
    path: PathBuf,
    responses: Mutex<Vec<RecordedResponse>>,
}

impl<C> fmt::Debug for RecordLlmClient<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordLlmClient")
            .field("path", &self.path)
            .field("recorded", &self.recorded())
            .finish()
    }
}

impl<C> RecordLlmClient<C> {
    /// 包装 `inner`，每条响应录制到 `path`。
    pub fn new(inner: C, path: impl Into<PathBuf>) -> Self {
        Self {
            inner,
            path: path.into(),
            responses: Mutex::new(Vec::new()),
        }
    }

    /// 录制文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 已录制条数。
    pub fn recorded(&self) -> usize {
        self.responses.lock().map(|r| r.len()).unwrap_or(0)
    }

    /// 把当前累计结果落盘。没有录制过任何响应时写入空序列。
    pub fn flush(&self) -> Result<(), FuzzForgeError> {
        let snapshot = self.snapshot()?;
        self.persist(&snapshot)
    }

    /// 复制一份录制缓冲（锁中毒时报错，不 panic）。
    fn snapshot(&self) -> Result<Vec<RecordedResponse>, FuzzForgeError> {
        self.responses
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| FuzzForgeError::Llm("录制缓冲锁已中毒".to_string()))
    }

    /// 原子写入：先写 `.json.tmp`，再 rename 覆盖目标文件。
    fn persist(&self, responses: &[RecordedResponse]) -> Result<(), FuzzForgeError> {
        let recording = Recording {
            schema_version: SCHEMA_VERSION,
            responses: responses.to_vec(),
        };
        let json = serde_json::to_vec_pretty(&recording)
            .map_err(|e| FuzzForgeError::Llm(format!("序列化录制文件失败: {e}")))?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| FuzzForgeError::io(parent, e))?;
            }
        }

        let mut tmp = self.path.clone();
        tmp.set_extension("json.tmp");
        fs::write(&tmp, &json).map_err(|e| FuzzForgeError::io(&tmp, e))?;
        fs::rename(&tmp, &self.path).map_err(|e| FuzzForgeError::io(&self.path, e))
    }
}

impl<C: LlmClient> LlmClient for RecordLlmClient<C> {
    fn tokens_used(&self) -> u64 {
        self.inner.tokens_used()
    }

    fn complete(
        &self,
        req: LlmRequest,
    ) -> impl Future<Output = Result<LlmResponse, FuzzForgeError>> + Send {
        async move {
            let response = self.inner.complete(req).await?;
            let recorded = RecordedResponse::from_response(&response);
            let snapshot = {
                let mut guard = self
                    .responses
                    .lock()
                    .map_err(|_| FuzzForgeError::Llm("录制缓冲锁已中毒".to_string()))?;
                guard.push(recorded);
                guard.clone()
            };
            self.persist(&snapshot)?;
            Ok(response)
        }
    }

    fn complete_tools(
        &self,
        req: faio_core::ToolRequest,
    ) -> impl Future<Output = Result<faio_core::ToolResponse, FuzzForgeError>> + Send {
        async move {
            let response = self.inner.complete_tools(req).await?;
            let recorded = RecordedResponse::from_tool_response(&response);
            let snapshot = {
                let mut guard = self
                    .responses
                    .lock()
                    .map_err(|_| FuzzForgeError::Llm("录制缓冲锁已中毒".to_string()))?;
                guard.push(recorded);
                guard.clone()
            };
            self.persist(&snapshot)?;
            Ok(response)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn request() -> LlmRequest {
        LlmRequest {
            system: String::new(),
            prompt: "hello".to_string(),
            max_tokens: 16,
            temperature: 0.0,
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("构造测试 runtime");
        runtime.block_on(future)
    }

    fn temp_path(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "faio-llm-test-{}-{}-{tag}.json",
            std::process::id(),
            n
        ))
    }

    fn sample(index: u64) -> RecordedResponse {
        RecordedResponse {
            text: format!("reply-{index}"),
            prompt_tokens: 3,
            completion_tokens: 5,
            tool_calls: Vec::new(),
        }
    }

    /// `LlmResponse` 没有实现 `Debug`（契约冻结），用这个辅助函数断言成功。
    fn expect_response(
        result: Result<LlmResponse, FuzzForgeError>,
        context: &str,
    ) -> LlmResponse {
        result.unwrap_or_else(|e| panic!("{context}: {e}"))
    }

    #[test]
    fn replay_hits_responses_in_order() {
        let replay = ReplayLlmClient::from_json(
            r#"{"schema_version":1,"responses":[
                {"text":"first","prompt_tokens":2,"completion_tokens":4},
                {"text":"second","prompt_tokens":6,"completion_tokens":8}
            ]}"#,
        )
        .expect("加载回放文件");

        assert_eq!(replay.len(), 2);
        assert_eq!(replay.remaining(), 2);

        let first = expect_response(block_on(replay.complete(request())), "第一帧");
        assert_eq!(first.text, "first");
        assert_eq!(first.prompt_tokens, 2);
        assert_eq!(replay.remaining(), 1);

        let second = expect_response(block_on(replay.complete(request())), "第二帧");
        assert_eq!(second.text, "second");
        assert_eq!(replay.remaining(), 0);
    }

    #[test]
    fn replay_reports_exhaustion() {
        let replay = ReplayLlmClient::from_responses(vec![sample(0)]);
        expect_response(block_on(replay.complete(request())), "第一帧应当命中");

        let err = block_on(replay.complete(request()))
            .err()
            .expect("第二帧应当耗尽");
        assert!(matches!(err, FuzzForgeError::Llm(_)));
        assert!(err.to_string().contains("耗尽"));
        assert_eq!(replay.remaining(), 0);
    }

    #[test]
    fn replay_accumulates_tokens() {
        let replay = ReplayLlmClient::from_responses(vec![sample(0), sample(1)]);
        block_on(replay.complete(request())).expect("第一帧");
        assert_eq!(replay.tokens_used(), 8);
        block_on(replay.complete(request())).expect("第二帧");
        assert_eq!(replay.tokens_used(), 16);
    }

    #[test]
    fn replay_accepts_bare_array_and_file() {
        let path = temp_path("bare");
        fs::write(&path, r#"[{"text":"only"}]"#).expect("写临时文件");
        let replay = ReplayLlmClient::from_path(&path).expect("从文件加载回放");
        let response = expect_response(block_on(replay.complete(request())), "命中");
        assert_eq!(response.text, "only");
        assert_eq!(response.prompt_tokens, 0);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn replay_rejects_invalid_json() {
        assert!(ReplayLlmClient::from_json("not json").is_err());
        assert!(ReplayLlmClient::from_path(temp_path("missing")).is_err());
    }

    /// 测试用的确定性客户端：第 n 次调用返回 `reply-n`。
    struct MockClient {
        calls: Mutex<usize>,
    }

    impl MockClient {
        fn new() -> Self {
            Self {
                calls: Mutex::new(0),
            }
        }
    }

    impl LlmClient for MockClient {
        fn complete(
            &self,
            _req: LlmRequest,
        ) -> impl Future<Output = Result<LlmResponse, FuzzForgeError>> + Send {
            async move {
                let index = {
                    let mut calls = self
                        .calls
                        .lock()
                        .map_err(|_| FuzzForgeError::Llm("mock 计数锁中毒".to_string()))?;
                    let index = *calls;
                    *calls = index + 1;
                    index
                };
                Ok(LlmResponse {
                    text: format!("reply-{index}"),
                    prompt_tokens: index as u64 + 1,
                    completion_tokens: 10,
                })
            }
        }
    }

    #[test]
    fn record_then_replay_roundtrip() {
        let path = temp_path("roundtrip");
        let recorder = RecordLlmClient::new(MockClient::new(), &path);

        expect_response(block_on(recorder.complete(request())), "第一次录制");
        expect_response(block_on(recorder.complete(request())), "第二次录制");
        assert_eq!(recorder.recorded(), 2);

        // 文件是合法的信封 JSON，且已原子落盘。
        let text = fs::read_to_string(&path).expect("读取录制文件");
        let value: serde_json::Value = serde_json::from_str(&text).expect("录制文件应是合法 JSON");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(
            value["responses"].as_array().map(Vec::len),
            Some(2),
            "两条响应都应被录制"
        );

        let replay = ReplayLlmClient::from_path(&path).expect("回放录制文件");
        let first = expect_response(block_on(replay.complete(request())), "回放第一帧");
        let second = expect_response(block_on(replay.complete(request())), "回放第二帧");
        assert_eq!(first.text, "reply-0");
        assert_eq!(first.prompt_tokens, 1);
        assert_eq!(first.completion_tokens, 10);
        assert_eq!(second.text, "reply-1");
        assert_eq!(second.prompt_tokens, 2);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn flush_writes_empty_recording() {
        let path = temp_path("empty");
        let recorder = RecordLlmClient::new(MockClient::new(), &path);
        recorder.flush().expect("空录制也应落盘");

        let text = fs::read_to_string(&path).expect("读取录制文件");
        let value: serde_json::Value = serde_json::from_str(&text).expect("合法 JSON");
        assert_eq!(value["schema_version"], SCHEMA_VERSION);
        assert_eq!(value["responses"].as_array().map(Vec::len), Some(0));

        let replay = ReplayLlmClient::from_path(&path).expect("空回放文件");
        assert!(replay.is_empty());
        let _ = fs::remove_file(&path);
    }
}

#[cfg(test)]
mod tool_cassette_tests {
    use super::*;
    use faio_core::ToolCall;

    /// cassette 必须能承载 tool_calls，否则重放时 agent 循环就断了。
    #[test]
    fn cassette_carries_tool_calls() {
        let json = r#"{
            "schema_version": 1,
            "responses": [
                {
                    "text": "",
                    "prompt_tokens": 5,
                    "completion_tokens": 2,
                    "tool_calls": [
                        { "id": "call_1", "name": "bash", "arguments": "{\"command\":\"ls\"}" }
                    ]
                }
            ]
        }"#;
        let recording: serde_json::Value = serde_json::from_str(json).expect("json");
        let entries = recording["responses"].as_array().expect("array");
        let recorded: RecordedResponse =
            serde_json::from_value(entries[0].clone()).expect("entry");
        assert_eq!(recorded.tool_calls.len(), 1);
        let back = recorded.to_tool_response();
        assert_eq!(back.tool_calls[0].id, "call_1");
        assert_eq!(back.tool_calls[0].name, "bash");
        assert_eq!(back.prompt_tokens, 5);
        // 普通响应仍然兼容旧 cassette
        let plain: RecordedResponse = serde_json::from_str(r#"{"text":"hi"}"#).expect("plain");
        assert!(plain.tool_calls.is_empty());
        assert_eq!(plain.to_response().text, "hi");
        let _ = ToolCall {
            id: String::new(),
            name: String::new(),
            arguments: String::new(),
        };
    }
}
