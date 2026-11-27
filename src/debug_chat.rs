//! One non-streaming completion sent from a credential debug check.
//!
//! The call happens only after admission has already chosen a single provider
//! and decided to forward. It is not retried, and it never selects another
//! provider. The upstream credential is used to authenticate the request and is
//! removed from any text this module returns.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use url::Url;

use crate::domain::{ProtocolType, SecretString};
use crate::proxy::transport::UpstreamConnector;
use crate::routing::target::build_upstream_uri;
use crate::routing::{ANTHROPIC_MESSAGES_PATH, OPENAI_CHAT_COMPLETIONS_PATH, resolve_route};

const ANTHROPIC_VERSION: &str = "2023-06-01";
const MAX_UPSTREAM_BODY: usize = 256 * 1024;
const MAX_REPLY_CHARS: usize = 16_000;
const MAX_ERROR_CHARS: usize = 500;

/// A prior turn the model is allowed to see. Debug notes are not turns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChatTurn {
    pub role: ChatRole,
    pub content: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChatRole {
    User,
    Assistant,
}

/// What one completion attempt produced. `error` is safe to show.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChatOutcome {
    pub contacted: bool,
    pub status: Option<u16>,
    pub reply: Option<String>,
    pub error: Option<String>,
}

/// Sends one completion and returns the model's text or a display-safe failure.
pub async fn complete(
    endpoint: &Url,
    protocol: ProtocolType,
    api_key: &SecretString,
    model: &str,
    messages: &[ChatTurn],
    connect_timeout: Duration,
    exchange_timeout: Duration,
) -> ChatOutcome {
    let path = match protocol {
        ProtocolType::OpenAi => OPENAI_CHAT_COMPLETIONS_PATH,
        ProtocolType::Anthropic => ANTHROPIC_MESSAGES_PATH,
    };
    let Ok(route) = resolve_route(protocol, &Method::POST, path, &Default::default()) else {
        return local_failure("target_invalid");
    };
    let Ok(uri) = build_upstream_uri(endpoint, &route, None) else {
        return local_failure("target_invalid");
    };
    let Ok(body) = request_body(protocol, model, messages) else {
        return local_failure("request_invalid");
    };

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    builder = match protocol {
        ProtocolType::OpenAi => {
            let mut rendered = String::from("Bearer ");
            rendered.push_str(api_key.expose());
            let Ok(value) = HeaderValue::from_str(&rendered) else {
                return local_failure("credential_unreadable");
            };
            builder.header(AUTHORIZATION, value)
        }
        ProtocolType::Anthropic => {
            let Ok(value) = HeaderValue::from_str(api_key.expose()) else {
                return local_failure("credential_unreadable");
            };
            builder
                .header("x-api-key", value)
                .header("anthropic-version", ANTHROPIC_VERSION)
        }
    };
    let Ok(request) = builder.body(Full::new(Bytes::from(body))) else {
        return local_failure("request_invalid");
    };

    let mut client_builder = Client::builder(TokioExecutor::new());
    client_builder
        .retry_canceled_requests(false)
        .pool_max_idle_per_host(0);
    let client = client_builder.build(UpstreamConnector::new(connect_timeout));

    let response = match tokio::time::timeout(exchange_timeout, client.request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => return local_failure("connect_failed"),
        Err(_) => return local_failure("timed_out"),
    };
    let status = response.status();
    let limited = Limited::new(response.into_body(), MAX_UPSTREAM_BODY);
    let bytes = match tokio::time::timeout(exchange_timeout, limited.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(_)) => {
            return ChatOutcome {
                contacted: true,
                status: Some(status.as_u16()),
                reply: None,
                error: Some("response_unreadable".to_owned()),
            };
        }
        Err(_) => return local_failure("timed_out"),
    };
    interpret(protocol, status, &bytes, api_key.expose())
}

/// The JSON body of one completion. Fails closed when the body cannot be encoded.
///
/// `model` is the upstream name the provider allows, never a custom name.
pub fn request_body(
    protocol: ProtocolType,
    model: &str,
    messages: &[ChatTurn],
) -> Result<Vec<u8>, serde_json::Error> {
    let messages = messages
        .iter()
        .map(|turn| {
            json!({
                "role": match turn.role {
                    ChatRole::User => "user",
                    ChatRole::Assistant => "assistant",
                },
                "content": turn.content,
            })
        })
        .collect::<Vec<_>>();
    let value = match protocol {
        ProtocolType::OpenAi => json!({
            "model": model,
            "messages": messages,
            "stream": false,
        }),
        ProtocolType::Anthropic => json!({
            "model": model,
            "max_tokens": 1024,
            "messages": messages,
        }),
    };
    serde_json::to_vec(&value)
}

/// Reads a completion response into a reply or a display-safe error.
pub fn interpret(
    protocol: ProtocolType,
    status: StatusCode,
    body: &[u8],
    secret: &str,
) -> ChatOutcome {
    let value = serde_json::from_slice::<Value>(body).ok();
    if status.is_success() {
        let reply = value
            .as_ref()
            .and_then(|value| assistant_text(protocol, value))
            .map(|text| limit_chars(&text, MAX_REPLY_CHARS));
        return ChatOutcome {
            contacted: true,
            status: Some(status.as_u16()),
            error: reply.is_none().then(|| "empty_reply".to_owned()),
            reply,
        };
    }
    let message = value.as_ref().and_then(error_text).unwrap_or_else(|| {
        String::from_utf8_lossy(body)
            .chars()
            .take(MAX_ERROR_CHARS)
            .collect()
    });
    ChatOutcome {
        contacted: true,
        status: Some(status.as_u16()),
        reply: None,
        error: Some(redact(&message, secret)),
    }
}

fn assistant_text(protocol: ProtocolType, value: &Value) -> Option<String> {
    match protocol {
        ProtocolType::OpenAi => match value.pointer("/choices/0/message/content")? {
            Value::String(text) if !text.is_empty() => Some(text.clone()),
            Value::Array(parts) => join_text(parts.iter().filter_map(|part| part.get("text"))),
            _ => None,
        },
        ProtocolType::Anthropic => {
            let parts = value.get("content")?.as_array()?;
            join_text(parts.iter().filter_map(|part| {
                (part.get("type").and_then(Value::as_str) == Some("text"))
                    .then(|| part.get("text"))
                    .flatten()
            }))
        }
    }
}

fn join_text<'a>(parts: impl Iterator<Item = &'a Value>) -> Option<String> {
    let mut text = String::new();
    for part in parts {
        if let Some(piece) = part.as_str() {
            text.push_str(piece);
        }
    }
    (!text.is_empty()).then_some(text)
}

fn error_text(value: &Value) -> Option<String> {
    value
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| value.get("message").and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

fn local_failure(code: &str) -> ChatOutcome {
    ChatOutcome {
        contacted: false,
        status: None,
        reply: None,
        error: Some(code.to_owned()),
    }
}

fn redact(text: &str, secret: &str) -> String {
    let cleaned = if secret.is_empty() {
        text.to_owned()
    } else {
        text.replace(secret, "[redacted]")
    };
    limit_chars(&cleaned, MAX_ERROR_CHARS)
}

fn limit_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_openai_body_names_the_upstream_model_and_does_not_stream() {
        let body = request_body(
            ProtocolType::OpenAi,
            "gpt-upstream",
            &[ChatTurn {
                role: ChatRole::User,
                content: "hello".to_owned(),
            }],
        )
        .expect("body");
        let value: Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(value["model"], "gpt-upstream");
        assert_eq!(value["stream"], false);
        assert_eq!(value["messages"][0]["role"], "user");
        assert_eq!(value["messages"][0]["content"], "hello");
    }

    #[test]
    fn an_openai_reply_is_the_assistant_text() {
        let raw = br#"{"choices":[{"message":{"role":"assistant","content":"hi there"}}]}"#;
        let outcome = interpret(ProtocolType::OpenAi, StatusCode::OK, raw, "secret");
        assert!(outcome.contacted);
        assert_eq!(outcome.status, Some(200));
        assert_eq!(outcome.reply.as_deref(), Some("hi there"));
        assert_eq!(outcome.error, None);
    }

    #[test]
    fn an_upstream_error_is_shown_and_the_credential_is_removed() {
        let raw = br#"{"error":{"message":"bad key secret"}}"#;
        let outcome = interpret(
            ProtocolType::Anthropic,
            StatusCode::UNAUTHORIZED,
            raw,
            "secret",
        );
        assert!(outcome.contacted);
        assert_eq!(outcome.reply, None);
        assert_eq!(outcome.error.as_deref(), Some("bad key [redacted]"));
    }

    #[test]
    fn an_anthropic_reply_joins_text_blocks() {
        let raw = br#"{"content":[{"type":"text","text":"one"},{"type":"text","text":" two"}]}"#;
        let outcome = interpret(ProtocolType::Anthropic, StatusCode::OK, raw, "");
        assert_eq!(outcome.reply.as_deref(), Some("one two"));
    }
}
