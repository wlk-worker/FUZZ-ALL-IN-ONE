//! 真实 HTTP 客户端：OpenAI 兼容的 `/chat/completions` 端点。
//!
//! 行为约定：
//! - 从 [`LlmConfig`] 读 `base_url` / `model` / `max_tokens` / `temperature`；
//!   [`LlmRequest`] 里非 0 的 `max_tokens` 与合法的 `temperature` 会覆盖配置；
//! - 超时固定 120 秒；请求失败后等待 2 秒重试一次，仍失败返回
//!   [`FuzzForgeError::Llm`]；
//! - 成功响应的 prompt/completion token 累加到 [`TokenCounter`]，通过
//!   [`OpenAiLlmClient::tokens_used`] 读取；
//! - `max_tokens_per_round` 在发请求前做硬闸：已用 token 达到上限时直接拒绝，
//!   不再烧钱；
//! - API key 由调用方注入（[`OpenAiLlmClient::new`]），只存在于内存，
//!   不写日志、不落盘，`Debug` 输出脱敏。

use crate::counter::TokenCounter;
use ff_core::config::LlmConfig;
use ff_core::error::FuzzForgeError;
use ff_core::traits::{LlmClient, LlmRequest, LlmResponse};
use reqwest::Client;
use serde_json::{json, Value};
use std::fmt;
use std::time::Duration;

/// 请求总超时：120 秒。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// 失败后的重试等待：2 秒（退化策略是"一次重试"，不做无限退避）。
pub const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(2);

/// 按顺序尝试的环境变量名。供 [`OpenAiLlmClient::from_env`] 使用。
pub const API_KEY_ENV_VARS: [&str; 2] = ["RUSTFUZZ_LLM_API_KEY", "OPENAI_API_KEY"];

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

impl OpenAiLlmClient {
    /// 用调用方注入的 api key 构造客户端。
    ///
    /// `base_url` / `model` / `api_key` 任一为空都返回 [`FuzzForgeError::Llm`]。
    pub fn new(config: LlmConfig, api_key: impl Into<String>) -> Result<Self, FuzzForgeError> {
        let api_key = api_key.into();
        if config.base_url.trim().is_empty() {
            return Err(FuzzForgeError::Llm("LlmConfig.base_url 不能为空".to_string()));
        }
        if config.model.trim().is_empty() {
            return Err(FuzzForgeError::Llm("LlmConfig.model 不能为空".to_string()));
        }
        if api_key.trim().is_empty() {
            return Err(FuzzForgeError::Llm("api_key 不能为空".to_string()));
        }

        let http = Client::builder()
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .map_err(|e| FuzzForgeError::Llm(format!("构建 HTTP 客户端失败: {e}")))?;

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
    /// 依次尝试 `RUSTFUZZ_LLM_API_KEY`、`OPENAI_API_KEY`。
    pub fn from_env(config: LlmConfig) -> Result<Self, FuzzForgeError> {
        let key = API_KEY_ENV_VARS
            .iter()
            .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
            .ok_or_else(|| {
                FuzzForgeError::Llm(format!(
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
    fn build_body(&self, req: &LlmRequest) -> Result<Value, FuzzForgeError> {
        if req.prompt.trim().is_empty() {
            return Err(FuzzForgeError::Llm("prompt 不能为空".to_string()));
        }

        let max_tokens = if req.max_tokens == 0 {
            self.config.max_tokens
        } else {
            req.max_tokens
        };
        if max_tokens == 0 {
            return Err(FuzzForgeError::Llm("max_tokens 不能为 0".to_string()));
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
    async fn send_once(&self, body: &Value) -> Result<Value, FuzzForgeError> {
        let response = self
            .http
            .post(self.endpoint())
            .bearer_auth(&self.api_key)
            .json(body)
            .send()
            .await
            .map_err(|e| FuzzForgeError::Llm(format!("请求 LLM 失败: {e}")))?;

        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| FuzzForgeError::Llm(format!("读取 LLM 响应失败: {e}")))?;

        if !status.is_success() {
            // 只保留前 512 个字符，避免日志被整页 HTML 撑爆；不包含任何鉴权头。
            let snippet: String = text.chars().take(512).collect();
            return Err(FuzzForgeError::Llm(format!(
                "LLM 返回 HTTP {}: {}",
                status.as_u16(),
                snippet
            )));
        }

        serde_json::from_str::<Value>(&text)
            .map_err(|e| FuzzForgeError::Llm(format!("LLM 响应不是合法 JSON: {e}")))
    }

    /// 完整调用流程：预算闸 → 构造请求 → 失败重试一次 → 解析并计数。
    async fn complete_inner(&self, req: LlmRequest) -> Result<LlmResponse, FuzzForgeError> {
        let limit = self.config.max_tokens_per_round;
        if limit > 0 && self.tokens.get() >= limit {
            return Err(FuzzForgeError::Llm(format!(
                "本轮 token 预算已用完（已用 {}，上限 {limit}）",
                self.tokens.get()
            )));
        }

        let body = self.build_body(&req)?;

        // 只记录模型名与用量，不记录 prompt / key。
        tracing::debug!(model = %self.config.model, "发送 LLM 请求");

        let value = match self.send_once(&body).await {
            Ok(value) => value,
            Err(first) => {
                tracing::warn!(error = %first, "LLM 请求失败，等待后重试一次");
                tokio::time::sleep(self.retry_delay).await;
                self.send_once(&body).await.map_err(|second| {
                    FuzzForgeError::Llm(format!("重试后仍失败（首次: {first}；重试: {second}）"))
                })?
            }
        };

        let response = parse_response(&value)?;
        self.tokens
            .add(response.prompt_tokens, response.completion_tokens);
        Ok(response)
    }
}

impl LlmClient for OpenAiLlmClient {
    fn complete(
        &self,
        req: LlmRequest,
    ) -> impl std::future::Future<Output = Result<LlmResponse, FuzzForgeError>> + Send {
        async move { self.complete_inner(req).await }
    }
}

/// 从 `/chat/completions` 响应 JSON 里提取文本与 usage。
fn parse_response(value: &Value) -> Result<LlmResponse, FuzzForgeError> {
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("未知错误");
        return Err(FuzzForgeError::Llm(format!("LLM 返回错误: {message}")));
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
            FuzzForgeError::Llm("LLM 响应缺少 choices[0].message.content".to_string())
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
            Err(FuzzForgeError::Llm(_))
        ));

        cfg = config();
        cfg.model = String::new();
        assert!(matches!(
            OpenAiLlmClient::new(cfg, "key"),
            Err(FuzzForgeError::Llm(_))
        ));

        assert!(matches!(
            OpenAiLlmClient::new(config(), ""),
            Err(FuzzForgeError::Llm(_))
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
        assert!(matches!(err, FuzzForgeError::Llm(_)));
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
        assert!(matches!(err, FuzzForgeError::Llm(_)));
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
        assert!(matches!(err, FuzzForgeError::Llm(_)));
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
