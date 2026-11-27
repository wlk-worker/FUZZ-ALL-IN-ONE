//! 真实 HTTP 客户端：OpenAI 兼容的 `/chat/completions` 端点。
//!
//! 行为约定：
//! - 从 [`LlmConfig`] 读 `base_url` / `model` / `max_tokens` / `temperature`；
//!   [`LlmRequest`] 里非 0 的 `max_tokens` 与合法的 `temperature` 会覆盖配置；
//! - 超时 90 秒（`FAIO_LLM_TIMEOUT_SECS` 可覆盖）；请求失败后指数退避重试，默认共 6 次尝试
//!   （`FAIO_LLM_RETRIES` 可调，夹在 1..=10），仍失败返回 [`FaioError::Llm`]；
//! - 成功响应的 prompt/completion token 累加到 [`TokenCounter`]，通过
//!   [`OpenAiLlmClient::tokens_used`] 读取；
//! - `max_tokens_per_round` 在发请求前做硬闸：已用 token 达到上限时直接拒绝，
//!   不再烧钱；
//! - API key 由调用方注入（[`OpenAiLlmClient::new`]），只存在于内存，
//!   不写日志、不落盘，`Debug` 输出脱敏。

use crate::counter::TokenCounter;
use faio_core::{ChatMessage, ToolChoice, ToolRequest, ToolResponse};
use faio_core::config::LlmConfig;
use faio_core::error::FaioError;
use faio_core::traits::{LlmClient, LlmRequest, LlmResponse};
use reqwest::Client;
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

/// 请求总超时：90 秒（`FAIO_LLM_TIMEOUT_SECS` 可覆盖）。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(90);

/// 单请求硬超时：`FAIO_LLM_TIMEOUT_SECS` 可覆盖（0/非法值回退默认）。
pub fn http_timeout() -> Duration {
    std::env::var("FAIO_LLM_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_TIMEOUT)
}

/// 失败后的**首次**重试等待：2 秒，之后指数退避（默认共 6 次尝试，见 `llm_max_attempts()`）。
pub const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(2);

/// 按顺序尝试的环境变量名。供 [`OpenAiLlmClient::from_env`] 使用。
///
/// 第二项是 `OPENAI_*`：它不是本项目的旧名，而是 OpenAI 生态的通用约定
/// （本机 `.env` 就用它），所以保留；改名前的 `RUSTFUZZ_LLM_*` 已不识别。
pub const API_KEY_ENV_VARS: [&str; 2] = ["FAIO_LLM_API_KEY", "OPENAI_API_KEY"];

/// 端点环境变量名（顺序同上）。`main.rs` 的 `pick` / `require_env` 共用这一份。
pub const BASE_URL_ENV_VARS: [&str; 2] = ["FAIO_LLM_BASE_URL", "OPENAI_BASE_URL"];

/// 模型环境变量名（顺序同上）。
pub const MODEL_ENV_VARS: [&str; 2] = ["FAIO_LLM_MODEL", "OPENAI_MODEL"];

/// OpenAI 兼容的 HTTP LLM 客户端。
///
/// 手工实现 `Debug`，避免 `api_key` 意外进入日志。
pub struct OpenAiLlmClient {
    config: LlmConfig,
    api_key: String,
    http: Client,
    tokens: TokenCounter,
    retry_delay: Duration,
}

impl fmt::Debug for OpenAiLlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiLlmClient")
            .field("base_url", &self.config.base_url)
            .field("model", &self.config.model)
            .field("max_tokens", &self.config.max_tokens)
            .field("temperature", &self.config.temperature)
            .field("api_key", &"<redacted>")
            .field("tokens_used", &self.tokens.get())
            .finish()
    }
}

/// 协议级 400（function.arguments 非 JSON）是偶发序列化错误：允许重问一次，
/// 否则无人值守时一个槽位会直接 0 tokens 报废。
fn is_protocol_retry(body: &str) -> bool {
    body.contains("function.arguments") || body.contains("must be in JSON format")
}

/// LLM 请求最多尝试几次（默认 **6**，`FAIO_LLM_RETRIES` 可调，夹在 1..=10）。
///
/// 演进：1 次 → 3 次 → 6 次。2026-11-22 实测 api.deepseek.com 短暂不可达
/// （3 次尝试 + 2s/4s 退避 ≈ 6 秒）把一整轮打死 —— 那一轮 fuzz 已经跑了 65 分钟、
/// 4 路都 measured、7 个 crash artifact，全废。网络抖动是常态，
/// 默认策略必须能扛住"十几秒的断连"。
fn llm_max_attempts() -> u32 {
    std::env::var("FAIO_LLM_RETRIES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n >= 1 && *n <= 10)
        .unwrap_or(6)
}

/// 结构性 400：盲重发同一个 body 必然再 400，必须直接放弃。
fn is_structural_llm_error(text: &str) -> bool {
    text.contains("invalid_request_error")
        || text.contains("must be followed by tool messages")
        || text.contains("tool_call_id")
}

impl OpenAiLlmClient {
    /// 用调用方注入的 api key 构造客户端。
    ///
    /// `base_url` / `model` / `api_key` 任一为空都返回 [`FaioError::Llm`]。
    pub fn new(config: LlmConfig, api_key: impl Into<String>) -> Result<Self, FaioError> {
        let api_key = api_key.into();
        if config.base_url.trim().is_empty() {
            return Err(FaioError::Llm("LlmConfig.base_url 不能为空".to_string()));
        }
        if config.model.trim().is_empty() {
            return Err(FaioError::Llm("LlmConfig.model 不能为空".to_string()));
        }
        if api_key.trim().is_empty() {
            return Err(FaioError::Llm("api_key 不能为空".to_string()));
        }

        let http = Client::builder()
            .timeout(http_timeout())
            .build()
            .map_err(|e| FaioError::Llm(format!("构建 HTTP 客户端失败: {e}")))?;

        Ok(Self {
            config,
            api_key,
            http,
            tokens: TokenCounter::new(),
            retry_delay: DEFAULT_RETRY_DELAY,
        })
    }

    /// 从环境变量读取 api key 后构造客户端（key 不落盘）。
    ///
    /// 依次尝试 `FAIO_LLM_API_KEY`、`OPENAI_API_KEY`。
    pub fn from_env(config: LlmConfig) -> Result<Self, FaioError> {
        let key = API_KEY_ENV_VARS
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
            .ok_or_else(|| {
                FaioError::Llm(format!(
                    "未找到 API key 环境变量（尝试: {}）",
                    API_KEY_ENV_VARS.join(", ")
                ))
            })?;
        Self::new(config, key)
    }

    /// 覆盖重试等待时间。仅用于单测，避免真的睡 2 秒。
    pub fn with_retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// 当前累计 token 用量（prompt + completion）。
    pub fn tokens_used(&self) -> u64 {
        self.tokens.get()
    }

    /// 实际请求的完整 URL（`base_url` 已带 `/chat/completions` 时不重复拼接）。
    pub fn endpoint(&self) -> String {
        let base = self.config.base_url.trim().trim_end_matches('/');
        if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{base}/chat/completions")
        }
    }

    /// 构造请求体。不记录、不落盘任何敏感内容。
    fn build_body(&self, req: &LlmRequest) -> Result<Value, FaioError> {
        if req.prompt.trim().is_empty() {
            return Err(FaioError::Llm("prompt 不能为空".to_string()));
        }

        let max_tokens = if req.max_tokens == 0 {
            self.config.max_tokens
        } else {
            req.max_tokens
        };
        if max_tokens == 0 {
            return Err(FaioError::Llm("max_tokens 不能为 0".to_string()));
        }

        let temperature = if req.temperature.is_finite() && req.temperature >= 0.0 {
            req.temperature
        } else {
            self.config.temperature
        };

        let mut messages: Vec<Value> = Vec::with_capacity(2);
        if !req.system.trim().is_empty() {
            messages.push(json!({ "role": "system", "content": req.system }));
        }
        messages.push(json!({ "role": "user", "content": req.prompt }));

        Ok(json!({
            "model": self.config.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }))
    }

    /// 发一次请求，返回解析后的 JSON。非 2xx 与非法 JSON 都归一化成 `Llm` 错误。
    async fn send_once(&self, body: &Value) -> Result<Value, FaioError> {
        let response = self
            .http
            .post(self.endpoint())
            .bearer_auth(&self.api_key)
            .json(body)
            .send()
            .await
            .map_err(|e| FaioError::Llm(format!("请求 LLM 失败: {e}")))?;

        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| FaioError::Llm(format!("读取 LLM 响应失败: {e}")))?;

        if !status.is_success() {
            // 只保留前 512 个字符，避免日志被整页 HTML 撑爆；不包含任何鉴权头。
            let snippet: String = text.chars().take(512).collect();
            return Err(FaioError::Llm(format!(
                "LLM 返回 HTTP {}: {}",
                status.as_u16(),
                snippet
            )));
        }

        serde_json::from_str::<Value>(&text)
            .map_err(|e| FaioError::Llm(format!("LLM 响应不是合法 JSON: {e}")))
    }

    /// 构造带工具的请求体（JSON Schema 原样透传）。
    fn build_tools_body(&self, req: &ToolRequest) -> Result<Value, FaioError> {
        if req.messages.is_empty() {
            return Err(FaioError::Llm("messages 不能为空".to_string()));
        }
        let max_tokens = if req.max_tokens == 0 {
            self.config.max_tokens
        } else {
            req.max_tokens
        };
        if max_tokens == 0 {
            return Err(FaioError::Llm("max_tokens 不能为 0".to_string()));
        }
        let temperature = if req.temperature.is_finite() && req.temperature >= 0.0 {
            req.temperature
        } else {
            self.config.temperature
        };
        let messages: Vec<Value> = req.messages.iter().map(render_message).collect();
        let mut body = json!({
            "model": self.config.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        });
        if !req.tools.is_empty() {
            let tools: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                    })
                })
                .collect();
            body["tools"] = json!(tools);
            body["tool_choice"] = json!(match req.tool_choice {
                ToolChoice::Auto => "auto",
                ToolChoice::None => "none",
                ToolChoice::Required => "required",
            });
        }
        Ok(body)
    }

    /// 带工具的完整调用：同样的预算闸、指数退避重试（默认最多 6 次）、token 计数。
    /// 把一次性成本从本轮预算闸里豁免（报告仍显示真实用量）。
    pub fn exempt_round_tokens(&self, n: u64) {
        self.tokens.exempt(n);
    }

    /// 发一次请求，失败按指数退避重试（默认共 6 次尝试，`FAIO_LLM_RETRIES` 可调）。
    ///
    /// 只重试**偶发**错误；结构性 400 立即放弃（盲重发只会得到同样的 400）。
    async fn send_retry(&self, body: &Value) -> Result<Value, FaioError> {
        let attempts = llm_max_attempts();
        let mut last = String::new();
        for attempt in 1..=attempts {
            match self.send_once(body).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let text = e.to_string();
                    if is_structural_llm_error(&text) {
                        return Err(FaioError::Llm(format!(
                            "不可重试的结构性 LLM 错误（已停止盲重发）：{text}"
                        )));
                    }
                    last = text;
                    if attempt < attempts {
                        let backoff =
                            self.retry_delay.saturating_mul(1u32 << (attempt - 1).min(5));
                        tracing::warn!(
                            error = %last,
                            attempt,
                            attempts,
                            backoff_ms = backoff.as_millis(),
                            "LLM 请求失败，退避后重试"
                        );
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(FaioError::Llm(format!(
            "重试后仍失败（尝试 {attempts} 次；最后: {last}）"
        )))
    }

    async fn complete_tools_inner(&self, req: ToolRequest) -> Result<ToolResponse, FaioError> {
        let limit = self.config.max_tokens_per_round;
        if limit > 0 && self.tokens.billed() >= limit {
            return Err(FaioError::Llm(format!(
                "本轮 token 预算已用完（应计 {}，真实已用 {}，上限 {limit}）",
                self.tokens.billed(),
                self.tokens.get()
            )));
        }

        let body = self.build_tools_body(&req)?;
        tracing::debug!(model = %self.config.model, "发送带工具的 LLM 请求");

        let value = match self.send_once(&body).await {
            Ok(value) => value,
            Err(first) => {
                let first_text = first.to_string();
                if is_structural_llm_error(&first_text) {
                    // 结构性 400 不是偶发：盲重发同一个 body 必然再 400。
                    return Err(FaioError::Llm(format!(
                        "不可重试的结构性 LLM 错误（已停止盲重发）：{first_text}"
                    )));
                }
                tracing::warn!(error = %first, "LLM 请求失败，等待后重试一次");
                tokio::time::sleep(self.retry_delay).await;
                // D17：协议级错误（arguments 非 JSON）重试时**带错误回显**，
                // 而不是盲目重发同一个 body——盲重发只会得到同样的 400。
                let retry_body = if is_protocol_retry(&first.to_string()) {
                    let mut retry_req = req.clone();
                    retry_req.messages.push(faio_core::ChatMessage::User {
                        content: "上一次请求被服务端拒绝：工具调用的 `arguments` 必须是合法 JSON 对象。\
                                  请重新给出 tool call，`arguments` 为合法 JSON（无注释、无尾逗号、字符串转义正确）。"
                            .to_string(),
                    });
                    self.build_tools_body(&retry_req)?
                } else {
                    body.clone()
                };
                // 这一轮本身再按 send_retry 重试（退避 + 默认最多 6 次尝试）。
                self.send_retry(&retry_body).await?
            }
        };

        let response = parse_tool_response(&value)?;
        self.tokens
            .add(response.prompt_tokens, response.completion_tokens);
        Ok(response)
    }

    /// 完整调用流程：预算闸 → 构造请求 → 失败重试（默认最多 6 次）→ 解析并计数。
    async fn complete_inner(&self, req: LlmRequest) -> Result<LlmResponse, FaioError> {
        let limit = self.config.max_tokens_per_round;
        if limit > 0 && self.tokens.billed() >= limit {
            return Err(FaioError::Llm(format!(
                "本轮 token 预算已用完（应计 {}，真实已用 {}，上限 {limit}）",
                self.tokens.billed(),
                self.tokens.get()
            )));
        }

        let body = self.build_body(&req)?;

        // 只记录模型名与用量，不记录 prompt / key。
        tracing::debug!(model = %self.config.model, "发送 LLM 请求");

        let value = match self.send_once(&body).await {
            Ok(value) => value,
            Err(first) => {
                let _ = &first;
                self.send_retry(&body).await?
            }
        };

        let response = parse_response(&value)?;
        self.tokens
            .add(response.prompt_tokens, response.completion_tokens);
        Ok(response)
    }
}

impl LlmClient for OpenAiLlmClient {
    fn exempt_round_tokens(&self, n: u64) {
        self.tokens.exempt(n);
    }

    fn billed_tokens(&self) -> u64 {
        self.tokens.billed()
    }

    fn tokens_used(&self) -> u64 {
        self.tokens.get()
    }

    fn complete(
        &self,
        req: LlmRequest,
    ) -> impl std::future::Future<Output = Result<LlmResponse, FaioError>> + Send {
        async move { self.complete_inner(req).await }
    }

    fn complete_tools(
        &self,
        req: ToolRequest,
    ) -> impl std::future::Future<Output = Result<ToolResponse, FaioError>> + Send {
        async move { self.complete_tools_inner(req).await }
    }
}

/// 把 `ChatMessage` 渲染成 OpenAI 线格式。
fn render_message(m: &ChatMessage) -> Value {
    match m {
        ChatMessage::System { content } => json!({ "role": "system", "content": content }),
        ChatMessage::User { content } => json!({ "role": "user", "content": content }),
        ChatMessage::Assistant {
            content,
            tool_calls,
        } => {
            if tool_calls.is_empty() {
                json!({ "role": "assistant", "content": content })
            } else {
                let calls: Vec<Value> = tool_calls
                    .iter()
                    .map(|c| {
                        json!({
                            "id": c.id,
                            "type": "function",
                            "function": { "name": c.name, "arguments": c.arguments }
                        })
                    })
                    .collect();
                json!({ "role": "assistant", "content": content, "tool_calls": calls })
            }
        }
        ChatMessage::Tool {
            tool_call_id,
            content,
        } => json!({ "role": "tool", "tool_call_id": tool_call_id, "content": content }),
    }
}

/// 解析带工具的响应：文本、`tool_calls`、usage。
fn parse_tool_response(value: &Value) -> Result<ToolResponse, FaioError> {
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        return Err(FaioError::Llm(format!("LLM 返回错误: {message}")));
    }

    let message = value
        .pointer("/choices/0/message")
        .ok_or_else(|| FaioError::Llm("LLM 响应缺少 choices[0].message".to_string()))?;

    let mut text = message
        .get("content")
        .and_then(extract_content)
        .unwrap_or_default();
    // completion 被 max_tokens 截断时，tool_calls 的 arguments 会变成非法 JSON，
    // 而模型只看到"参数不是合法 JSON"，不知道是自己被截断了。
    // 把这条事实直接写进助手文本，下一轮上下文里它就看得见。
    let truncated = value
        .pointer("/choices/0/finish_reason")
        .and_then(|v| v.as_str())
        .map(|r| r == "length")
        .unwrap_or(false);
    if truncated {
        tracing::warn!("LLM 输出被截断（finish_reason=length），tool_calls 可能不完整");
        text.push_str(
            "\n\n[输出被截断] 本轮回复撞到 max_tokens，工具参数可能不完整。\
             下次写长文件请用 `write_file` 的 `mode=\"append\"` 分段追加，\
             不要写片段文件、也不要用 bash cat >> 。",
        );
    }

    let mut tool_calls = Vec::new();
    if let Some(items) = message.get("tool_calls").and_then(|v| v.as_array()) {
        for (i, item) in items.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("call_{i}"));
            let name = item
                .pointer("/function/name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = item
                .pointer("/function/arguments")
                .and_then(|v| v.as_str())
                .unwrap_or("{}")
                .to_string();
            tool_calls.push(faio_core::ToolCall {
                id,
                name,
                arguments,
            });
        }
    }

    let prompt_tokens = value
        .pointer("/usage/prompt_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let completion_tokens = value
        .pointer("/usage/completion_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    Ok(ToolResponse {
        text,
        tool_calls,
        prompt_tokens,
        completion_tokens,
    })
}

/// 从 `/chat/completions` 响应 JSON 里提取文本与 usage。
fn parse_response(value: &Value) -> Result<LlmResponse, FaioError> {
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("未知错误");
        return Err(FaioError::Llm(format!("LLM 返回错误: {message}")));
    }

    let text = value
        .pointer("/choices/0/message/content")
        .and_then(extract_content)
        .or_else(|| {
            value
                .pointer("/choices/0/text")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| {
            FaioError::Llm("LLM 响应缺少 choices[0].message.content".to_string())
        })?;

    let prompt_tokens = value
        .pointer("/usage/prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completion_tokens = value
        .pointer("/usage/completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    Ok(LlmResponse {
        text,
        prompt_tokens,
        completion_tokens,
    })
}

/// `content` 既可以是字符串，也可以是 `[{ "type": "text", "text": "..." }]` 数组。
fn extract_content(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    let parts = value.as_array()?;
    let mut buffer = String::new();
    for part in parts {
        if let Some(text) = part.get("text").and_then(Value::as_str) {
            buffer.push_str(text);
        } else if let Some(text) = part.as_str() {
            buffer.push_str(text);
        }
    }
    if buffer.is_empty() {
        None
    } else {
        Some(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;
    use std::time::Instant;

    fn config() -> LlmConfig {
        LlmConfig {
            base_url: "http://127.0.0.1:1/v1".to_string(),
            model: "test-model".to_string(),
            max_tokens: 1024,
            temperature: 0.2,
            ..LlmConfig::default()
        }
    }

    fn request(prompt: &str) -> LlmRequest {
        LlmRequest {
            system: String::new(),
            prompt: prompt.to_string(),
            max_tokens: 0,
            temperature: 0.2,
        }
    }

    #[test]
    fn rejects_empty_required_config() {
        let mut cfg = config();
        assert!(OpenAiLlmClient::new(cfg.clone(), "key").is_ok());

        cfg.base_url = "  ".to_string();
        assert!(matches!(
            OpenAiLlmClient::new(cfg.clone(), "key"),
            Err(FaioError::Llm(_))
        ));

        cfg = config();
        cfg.model = String::new();
        assert!(matches!(
            OpenAiLlmClient::new(cfg, "key"),
            Err(FaioError::Llm(_))
        ));

        assert!(matches!(
            OpenAiLlmClient::new(config(), ""),
            Err(FaioError::Llm(_))
        ));
    }

    #[test]
    fn endpoint_does_not_duplicate_suffix() {
        let mut cfg = config();
        cfg.base_url = "http://localhost:8080/v1/".to_string();
        let client = OpenAiLlmClient::new(cfg, "key").expect("构造客户端");
        assert_eq!(client.endpoint(), "http://localhost:8080/v1/chat/completions");

        let mut cfg = config();
        cfg.base_url = "http://localhost:8080/v1/chat/completions".to_string();
        let client = OpenAiLlmClient::new(cfg, "key").expect("构造客户端");
        assert_eq!(client.endpoint(), "http://localhost:8080/v1/chat/completions");
    }

    #[test]
    fn body_uses_config_defaults_and_request_overrides() {
        let client = OpenAiLlmClient::new(config(), "key").expect("构造客户端");

        // 请求没给 max_tokens → 用配置的 1024；temperature 用请求值。
        let body = client.build_body(&request("hi")).expect("构造请求体");
        assert_eq!(body["model"], "test-model");
        assert_eq!(body["max_tokens"], 1024);
        assert!((body["temperature"].as_f64().unwrap_or(f64::NAN) - 0.2).abs() < 1e-6);
        assert_eq!(body["messages"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["messages"][0]["role"], "user");

        // 请求显式覆盖。
        let req = LlmRequest {
            system: "你是 fuzz 助手".to_string(),
            prompt: "hi".to_string(),
            max_tokens: 32,
            temperature: 0.9,
        };
        let body = client.build_body(&req).expect("构造请求体");
        assert_eq!(body["max_tokens"], 32);
        assert!((body["temperature"].as_f64().unwrap_or(f64::NAN) - 0.9).abs() < 1e-6);
        assert_eq!(body["messages"].as_array().map(Vec::len), Some(2));
        assert_eq!(body["messages"][0]["role"], "system");
    }

    #[test]
    fn rejects_empty_prompt_and_zero_max_tokens() {
        let client = OpenAiLlmClient::new(config(), "key").expect("构造客户端");
        assert!(client.build_body(&request("   ")).is_err());

        let mut cfg = config();
        cfg.max_tokens = 0;
        let client = OpenAiLlmClient::new(cfg, "key").expect("构造客户端");
        assert!(client.build_body(&request("hi")).is_err());
    }

    #[test]
    fn debug_does_not_leak_api_key() {
        let client = OpenAiLlmClient::new(config(), "sk-super-secret").expect("构造客户端");
        let rendered = format!("{client:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("sk-super-secret"));
    }

    #[test]
    fn parses_content_usage_and_error_responses() {
        let value = json!({
            "choices": [{ "message": { "content": "hello" } }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 7 }
        });
        let response = parse_response(&value).expect("应当解析成功");
        assert_eq!(response.text, "hello");
        assert_eq!(response.prompt_tokens, 11);
        assert_eq!(response.completion_tokens, 7);

        // 数组形式的 content 会被拼接。
        let value = json!({
            "choices": [{ "message": { "content": [
                {"type": "text", "text": "a"}, {"type": "text", "text": "b"}
            ] } }]
        });
        assert_eq!(parse_response(&value).expect("数组 content").text, "ab");

        // 缺 usage → 计 0。
        let value = json!({ "choices": [{ "message": { "content": "x" } }] });
        let response = parse_response(&value).expect("缺 usage 也应成功");
        assert_eq!((response.prompt_tokens, response.completion_tokens), (0, 0));

        // error 对象 → Llm 错误。
        let value = json!({ "error": { "message": "quota exceeded" } });
        let err = parse_response(&value)
            .err()
            .expect("error 应报错");
        assert!(matches!(err, FaioError::Llm(_)));
        assert!(err.to_string().contains("quota exceeded"));

        // 没有 choices → Llm 错误。
        assert!(parse_response(&json!({})).is_err());
    }

    #[test]
    fn budget_guard_rejects_before_network() {
        let mut cfg = config();
        cfg.max_tokens_per_round = 10;
        let client = OpenAiLlmClient::new(cfg, "key").expect("构造客户端");
        client.tokens.add(10, 0);

        let err = futures_block_on(client.complete(request("hi")))
            .err()
            .expect("应当被预算闸拦住");
        assert!(matches!(err, FaioError::Llm(_)));
        assert!(err.to_string().contains("预算"));
    }

    /// 一次失败后重试成功：用本机临时 HTTP 服务模拟，完全不碰外网。
    #[test]
    fn retries_once_then_succeeds_against_local_server() {
        let server = spawn_flaky_server(
            1,
            r#"{"choices":[{"message":{"content":"recovered"}}],
                "usage":{"prompt_tokens":3,"completion_tokens":4}}"#,
        );
        let mut cfg = config();
        cfg.base_url = server.base_url.clone();
        let client = OpenAiLlmClient::new(cfg, "key")
            .expect("构造客户端")
            .with_retry_delay(Duration::from_millis(1));

        let response = futures_block_on(client.complete(request("hi")))
            .unwrap_or_else(|e| panic!("第一次 500 后应当重试成功: {e}"));
        assert_eq!(response.text, "recovered");
        assert_eq!(response.prompt_tokens, 3);
        assert_eq!(response.completion_tokens, 4);
        assert_eq!(client.tokens_used(), 7, "只有成功响应才计 token");
        server.join();
    }

    /// 两次都失败：返回 Llm 错误，且不该产生任何 token 记录。
    #[test]
    fn double_failure_returns_llm_error_offline() {
        // 非法 URL：reqwest 解析阶段立即失败，天然离线。
        let mut cfg = config();
        cfg.base_url = "not a valid url".to_string();
        let client = OpenAiLlmClient::new(cfg, "key")
            .expect("构造客户端")
            .with_retry_delay(Duration::from_millis(1));

        let err = futures_block_on(client.complete(request("hi")))
            .err()
            .expect("应当失败");
        assert!(matches!(err, FaioError::Llm(_)));
        assert!(err.to_string().contains("重试后仍失败"));
        assert_eq!(client.tokens_used(), 0, "失败请求不应计 token");
    }

    struct FlakyServer {
        base_url: String,
        handle: Option<JoinHandle<()>>,
    }

    impl FlakyServer {
        fn join(mut self) {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// 起一个本机临时 HTTP 服务：前 `failures` 个请求返回 500，之后返回成功 JSON。
    ///
    /// 用非阻塞 accept + 超时上限，保证测试不会挂死。
    fn spawn_flaky_server(failures: usize, success_body: &'static str) -> FlakyServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定本机临时端口");
        listener.set_nonblocking(true).expect("设置非阻塞");
        let port = listener.local_addr().expect("读取本地端口").port();

        let handle = std::thread::spawn(move || {
            let max_connections = failures + 1;
            let mut served = 0usize;
            let deadline = Instant::now() + Duration::from_secs(10);
            while served < max_connections && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        // 读到请求头结束即可，不需要读取完整 body。
                        let mut request = Vec::new();
                        let mut buffer = [0u8; 1024];
                        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut buffer) {
                                Ok(0) => break,
                                Ok(n) => request.extend_from_slice(&buffer[..n]),
                                Err(_) => break,
                            }
                        }

                        let (status, body) = if served < failures {
                            ("500 Internal Server Error", "{\"error\":\"boom\"}")
                        } else {
                            ("200 OK", success_body)
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                        served += 1;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        FlakyServer {
            base_url: format!("http://127.0.0.1:{port}/v1"),
            handle: Some(handle),
        }
    }

    /// 不引入 `futures` 依赖，用 tokio 的 current-thread runtime 驱动单个 future。
    fn futures_block_on<F: std::future::Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("构造测试 runtime");
        runtime.block_on(future)
    }
}

#[cfg(test)]
mod tool_tests {
    use super::*;
    use faio_core::{LlmClient, LlmRequest, ToolCall, ToolSchema};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn schema() -> ToolSchema {
        ToolSchema {
            name: "echo".to_string(),
            description: "回显".to_string(),
            parameters: json!({
                "type": "object",
                "properties": { "text": { "type": "string" } },
                "required": ["text"]
            }),
        }
    }

    fn request(messages: Vec<ChatMessage>) -> ToolRequest {
        ToolRequest {
            messages,
            tools: vec![schema()],
            max_tokens: 256,
            temperature: 0.0,
            tool_choice: ToolChoice::Auto,
        }
    }

    #[test]
    fn renders_tool_schema_and_tool_message() {
        let built = OpenAiLlmClient::new(
            faio_core::LlmConfig {
                base_url: "http://127.0.0.1:1".to_string(),
                model: "m".to_string(),
                ..faio_core::LlmConfig::default()
            },
            "k".to_string(),
        );
        assert!(built.is_ok(), "client 构造失败");
        let client = match built {
            Ok(c) => c,
            Err(_) => return,
        };
        let req = request(vec![
            ChatMessage::User {
                content: "跑一下".to_string(),
            },
            ChatMessage::Assistant {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: "call_1".to_string(),
                    name: "echo".to_string(),
                    arguments: "{\"text\":\"hi\"}".to_string(),
                }],
            },
            ChatMessage::Tool {
                tool_call_id: "call_1".to_string(),
                content: "echo:hi".to_string(),
            },
        ]);
        let body = client.build_tools_body(&req).expect("body");
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "echo");
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body["messages"][2]["role"], "tool");
        assert_eq!(body["messages"][2]["tool_call_id"], "call_1");
        assert_eq!(body["messages"][1]["tool_calls"][0]["id"], "call_1");
    }

    #[test]
    fn parses_tool_calls_from_response() {
        let value = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_9",
                        "type": "function",
                        "function": { "name": "bash", "arguments": "{\"command\":\"ls\"}" }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 7 }
        });
        let r = parse_tool_response(&value).expect("parse");
        assert_eq!(r.text, "");
        assert_eq!(r.tool_calls.len(), 1);
        assert_eq!(r.tool_calls[0].id, "call_9");
        assert_eq!(r.tool_calls[0].name, "bash");
        assert_eq!(r.prompt_tokens, 11);
        assert_eq!(r.completion_tokens, 7);
    }

    /// 默认实现必须直接报错，否则旧 client 会静默走错路径。
    struct NoTools;
    impl LlmClient for NoTools {
        fn complete(
            &self,
            _req: LlmRequest,
        ) -> impl std::future::Future<Output = Result<LlmResponse, FaioError>> + Send
        {
            async { Err(FaioError::Llm("未实现".to_string())) }
        }
    }

    struct Scripted {
        replies: Vec<ToolResponse>,
        next: AtomicUsize,
    }

    impl LlmClient for Scripted {
        fn complete(
            &self,
            _req: LlmRequest,
        ) -> impl std::future::Future<Output = Result<LlmResponse, FaioError>> + Send
        {
            async { Err(FaioError::Llm("未实现".to_string())) }
        }

        fn complete_tools(
            &self,
            _req: ToolRequest,
        ) -> impl std::future::Future<Output = Result<ToolResponse, FaioError>> + Send
        {
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            let reply = self.replies.get(i).cloned();
            async move {
                match reply {
                    Some(r) => Ok(r),
                    None => Err(FaioError::Llm("脚本用完".to_string())),
                }
            }
        }
    }

    /// 验收：tool_call → 执行 → tool_call_id 配对 → 第二轮拿文本。
    #[tokio::test]
    async fn pairs_tool_call_id_across_turns() {
        let client = Scripted {
            replies: vec![
                ToolResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "call_1".to_string(),
                        name: "echo".to_string(),
                        arguments: "hi".to_string(),
                    }],
                    prompt_tokens: 3,
                    completion_tokens: 2,
                },
                ToolResponse {
                    text: "done".to_string(),
                    tool_calls: Vec::new(),
                    prompt_tokens: 4,
                    completion_tokens: 1,
                },
            ],
            next: AtomicUsize::new(0),
        };

        let mut messages = vec![ChatMessage::User {
            content: "跑 echo".to_string(),
        }];

        let first = client
            .complete_tools(request(messages.clone()))
            .await
            .expect("第一轮");
        assert_eq!(first.tool_calls.len(), 1);
        assert_eq!(first.tool_calls[0].id, "call_1");

        let observation = format!("echo:{}", first.tool_calls[0].arguments);
        messages.push(ChatMessage::Assistant {
            content: first.text.clone(),
            tool_calls: first.tool_calls.clone(),
        });
        messages.push(ChatMessage::Tool {
            tool_call_id: first.tool_calls[0].id.clone(),
            content: observation,
        });

        let second = client.complete_tools(request(messages.clone())).await.expect("第二轮");
        assert_eq!(second.text, "done");
        assert!(second.tool_calls.is_empty());

        // 配对检查：工具消息的 id 必须等于第一轮 tool_call 的 id
        let mut paired = false;
        for m in &messages {
            if let ChatMessage::Tool { tool_call_id, .. } = m {
                assert_eq!(tool_call_id, "call_1");
                paired = true;
            }
        }
        assert!(paired, "缺 tool 消息");
    }

    /// 真实端点验收（默认忽略）：证明模型接受 `tools` 字段并回 `tool_calls`。
    /// 跑法：`source scripts/llm-env.sh && cargo test -p faio-llm -- --ignored live_tool_call`
    #[test]
    #[ignore = "需要真实 LLM 端点"]
    fn live_tool_call_roundtrip() {
        let base = std::env::var("OPENAI_BASE_URL").unwrap_or_default();
        let model = std::env::var("OPENAI_MODEL").unwrap_or_default();
        if base.trim().is_empty() || model.trim().is_empty() {
            println!("SKIP: 缺 OPENAI_BASE_URL 或 OPENAI_MODEL");
            return;
        }
        let config = faio_core::LlmConfig {
            base_url: base,
            model,
            ..faio_core::LlmConfig::default()
        };
        let client = match OpenAiLlmClient::from_env(config) {
            Ok(c) => c,
            Err(e) => {
                println!("SKIP: 无法从环境构造客户端: {e}");
                return;
            }
        };
        let req = ToolRequest {
            messages: vec![ChatMessage::User {
                content: "请调用 echo 工具，参数 text 设为 \"hi\"。只调用工具，不要解释。".to_string(),
            }],
            tools: vec![schema()],
            max_tokens: 512,
            temperature: 0.0,
            tool_choice: ToolChoice::Auto,
        };
        let built = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        assert!(built.is_ok(), "runtime 构造失败");
        let rt = match built {
            Ok(r) => r,
            Err(_) => return,
        };
        let result = rt.block_on(client.complete_tools(req));
        match result {
            Ok(r) => {
                println!(
                    "LIVE text={:?} tool_calls={:?} tokens={}/{}",
                    r.text, r.tool_calls, r.prompt_tokens, r.completion_tokens
                );
                assert!(
                    !r.tool_calls.is_empty(),
                    "模型没有返回 tool_calls（可能不接受 tools 字段）"
                );
                assert_eq!(r.tool_calls[0].name, "echo");
                assert!(!r.tool_calls[0].id.is_empty(), "tool_call 缺少 id");
            }
            Err(e) => {
                println!("LIVE FAILED: {e}");
                assert!(false, "真实调用失败");
            }
        }
    }

    #[tokio::test]
    async fn default_impl_rejects_tool_calls() {
        let err = NoTools.complete_tools(request(Vec::new())).await;
        assert!(err.is_err());
    }
}
