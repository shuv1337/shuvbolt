//! `shuvbolt mcp`: a Model Context Protocol server on stdin and stdout for
//! AI coding agents, that never hands out a secret value.
//!
//! JSON-RPC 2.0, one message per line (MCP's stdio transport): `initialize`,
//! `ping`, `tools/list` and `tools/call`, with notifications such as
//! `notifications/initialized` accepted and left unanswered. It speaks the
//! stateless revision (2026-07-28) too: `server/discover` instead of the
//! handshake, and a request naming that revision in its `_meta` gets a
//! result stamped for it ([`Era::Modern`]). It keeps no state between
//! requests, so one process can serve every directory (OpenCode pools it). Its tools
//! ([`tools`]) ask the daemon only what carries no values (`status`,
//! `vault-list`, `item-list`, `health`), never `item-get`, `item-code` or
//! `resolve`, so no value ever reaches this process to leak. An agent that
//! needs a credential gets a `shuvbolt ask` command, which keeps the value
//! out of the agent's process too
//! (docs/broker.md).
//!
//! It never starts the daemon or unlocks the store: a locked or stopped
//! daemon is a tool result saying so.

mod hint;
mod tools;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;

use anyhow::Result;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::paths::Paths;

/// The revisions this server speaks through `initialize`, newest first. A
/// client asking for another gets the newest.
const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The stateless revisions it speaks, newest first: no handshake, each
/// request naming its revision in `_meta`, offered by `server/discover`.
/// Never offered by `initialize`, which is the older revisions' handshake.
const MODERN_VERSIONS: [&str; 1] = ["2026-07-28"];

/// The `_meta` keys a stateless request names its revision by, and a result
/// names this server by.
const PROTOCOL_VERSION_META: &str = "io.modelcontextprotocol/protocolVersion";
const SERVER_INFO_META: &str = "io.modelcontextprotocol/serverInfo";

/// How long a client may keep the tool list: it never changes while this
/// process runs.
const TOOLS_TTL_MS: u64 = 60 * 60 * 1000;

const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;

/// What the server tells the agent when it connects.
const INSTRUCTIONS: &str = "Shuvbolt is the person's password manager. These tools show \
vault and item metadata, never values. When a command needs a credential, call \
deadbolt_ask and run the `shuvbolt ask` command it returns: Shuvbolt confirms \
with the person (or auto-approves items in an auto-approve vault) and injects \
the credential through a local broker without you seeing it. Never ask the \
person to paste a secret.";

/// A JSON-RPC error: its code and message.
#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: INVALID_PARAMS,
            message: message.into(),
        }
    }
}

/// Serves MCP on this process's stdin and stdout until stdin closes.
pub async fn run(paths: &Paths) -> Result<()> {
    serve(
        paths,
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
    )
    .await
}

/// Serves MCP on `reader` and `writer` until `reader` ends.
pub async fn serve(
    paths: &Paths,
    reader: impl AsyncBufRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
) -> Result<()> {
    let install = crate::binary::Install::current();
    let replacement = || {
        install
            .as_ref()
            .and_then(crate::binary::Install::replacement)
    };
    let mut lines = reader.lines();
    let mut queued = VecDeque::<String>::new();
    loop {
        let line = match queued.pop_front() {
            Some(line) => line,
            None => match lines.next_line().await? {
                Some(line) => line,
                None => return Ok(()),
            },
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = reply_frame(paths, &line, &replacement);
        let output = if let Some(id) = passkey_call_id(&line) {
            // Keep reading while the daemon holds the approval. Dropping
            // this future closes its socket (or stops its replacement worker).
            tokio::pin!(response);
            loop {
                tokio::select! {
                    biased;
                    frame = lines.next_line() => {
                        let Some(frame) = frame? else { return Ok(()) };
                        match serde_json::from_str::<Value>(&frame) {
                            Ok(message) if is_cancellation(&message) => {
                                if let Some(target) = message["params"].get("requestId") {
                                    if target == &id {
                                        break Vec::new();
                                    }
                                    queued.retain(|line| passkey_call_id(line).as_ref() != Some(target));
                                }
                            }
                            _ => {
                                anyhow::ensure!(queued.len() < 64, "too many MCP frames queued during approval");
                                queued.push_back(frame);
                            }
                        }
                    }
                    output = &mut response => break output?,
                }
            }
        } else {
            response.await?
        };
        if !output.is_empty() {
            writer.write_all(&output).await?;
            writer.flush().await?;
        }
    }
}

fn passkey_call_id(line: &str) -> Option<Value> {
    let message: Value = serde_json::from_str(line).ok()?;
    if message["jsonrpc"] == "2.0"
        && message["method"] == "tools/call"
        && message["params"]["name"] == "deadbolt_browser_passkey"
    {
        message.get("id").cloned()
    } else {
        None
    }
}

fn is_cancellation(message: &Value) -> bool {
    message["jsonrpc"] == "2.0"
        && message["method"] == "notifications/cancelled"
        && message.get("id").is_none()
}

async fn reply_frame(
    paths: &Paths,
    line: &str,
    replacement: &impl Fn() -> Option<std::path::PathBuf>,
) -> Result<Vec<u8>> {
    // Keep the pooled pipes and their read-ahead. A worker per frame after
    // an update avoids nested proxies. No request bytes in argv or on disk.
    if let Some(path) = replacement() {
        return forwarded(path, line).await;
    }
    let Some(reply) = answer(paths, line).await else {
        return Ok(Vec::new());
    };
    // Only the daemon's pre-dispatch version refusal makes replay safe.
    if version_refused(&reply)
        && let Some(path) = replacement()
    {
        return forwarded(path, line).await;
    }
    let mut out = serde_json::to_vec(&reply)?;
    out.push(b'\n');
    Ok(out)
}

fn version_refused(reply: &Value) -> bool {
    let result = &reply["result"];
    result["isError"] == true
        && result["structuredContent"]["error"] == crate::protocol::ErrorCode::Version.name()
}

/// The updated program's answer to `line`, or an error naming the way out
/// when it can't give one: the client still hears back on that request.
async fn forwarded(path: std::path::PathBuf, line: &str) -> Result<Vec<u8>> {
    let id = serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|m| m.get("method").is_some().then(|| m.get("id").cloned())?);
    match (forward(path, line).await, id) {
        (Ok(out), id) if id.is_none() || out.ends_with(b"\n") => Ok(out),
        (_, None) => Ok(Vec::new()),
        (_, Some(id)) => {
            let mut out = serde_json::to_vec(&failure(id, INTERNAL_ERROR, UPDATED_FAILED))?;
            out.push(b'\n');
            Ok(out)
        }
    }
}

const UPDATED_FAILED: &str =
    "Shuvbolt was updated and the new version didn't answer: restart the MCP server";

async fn forward(path: std::path::PathBuf, line: &str) -> Result<Vec<u8>> {
    use std::process::Stdio;
    let mut child = tokio::process::Command::new(path)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stdin"))?;
    input.write_all(line.as_bytes()).await?;
    input.write_all(b"\n").await?;
    if passkey_call_id(line).is_some() {
        // EOF is cancellation for this tool. Keep the worker's input open
        // until its one reply or until the parent drops the worker.
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stdout"))?;
        let mut reply = Vec::new();
        BufReader::new(stdout).read_until(b'\n', &mut reply).await?;
        drop(input);
        anyhow::ensure!(child.wait().await?.success(), "{UPDATED_FAILED}");
        return Ok(reply);
    }
    drop(input);
    let output = child.wait_with_output().await?;
    anyhow::ensure!(output.status.success(), "{UPDATED_FAILED}");
    Ok(output.stdout)
}

/// The reply to one line, or `None` for a notification or a client's
/// response.
async fn answer(paths: &Paths, line: &str) -> Option<Value> {
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return Some(failure(Value::Null, PARSE_ERROR, "parse error"));
    };
    let Some(message) = message.as_object() else {
        return Some(failure(
            Value::Null,
            INVALID_REQUEST,
            "expected one JSON-RPC 2.0 request object",
        ));
    };
    let id = message.get("id").cloned();
    let method = message.get("method").and_then(Value::as_str);
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(failure(
            id.unwrap_or(Value::Null),
            INVALID_REQUEST,
            "expected jsonrpc \"2.0\"",
        ));
    }
    let Some(method) = method else {
        // A response to a request of ours (we make none) needs no answer.
        if message.contains_key("result") || message.contains_key("error") {
            return None;
        }
        return Some(failure(
            id.unwrap_or(Value::Null),
            INVALID_REQUEST,
            "expected a method",
        ));
    };
    // Notifications (`notifications/initialized`, `notifications/cancelled`)
    // are never answered.
    let id = id?;
    let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
    let era = match Era::of(method, &params) {
        Ok(era) => era,
        Err(requested) => return Some(unsupported(id, &requested)),
    };
    Some(match dispatch(paths, method, &params).await {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": era.stamp(method, result)}),
        Err(error) => failure(id, error.code, &error.message),
    })
}

/// The protocol era a request is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Era {
    /// After an `initialize` handshake (2025-11-25 and older).
    Legacy,
    /// Stateless (2026-07-28): every result carries `resultType`, the
    /// server's identity in `_meta`, and a list's cache hints.
    Modern,
}

impl Era {
    /// `server/discover` is the stateless revision's own; another request is
    /// stateless when its `_meta` names a revision. `Err` with that revision
    /// if this server doesn't speak it.
    fn of(method: &str, params: &Value) -> Result<Self, String> {
        let named = params
            .get("_meta")
            .and_then(|meta| meta.get(PROTOCOL_VERSION_META))
            .and_then(Value::as_str);
        match named {
            Some(version) if MODERN_VERSIONS.contains(&version) => Ok(Self::Modern),
            Some(version) => Err(version.to_string()),
            None if method == "server/discover" => Ok(Self::Modern),
            None => Ok(Self::Legacy),
        }
    }

    fn stamp(self, method: &str, mut result: Value) -> Value {
        if self == Self::Legacy {
            return result;
        }
        if let Some(fields) = result.as_object_mut() {
            fields.insert("resultType".into(), json!("complete"));
            let mut meta = serde_json::Map::new();
            meta.insert(SERVER_INFO_META.into(), server_info());
            fields.insert("_meta".into(), Value::Object(meta));
            if matches!(method, "tools/list" | "server/discover") {
                fields.insert("ttlMs".into(), json!(TOOLS_TTL_MS));
                fields.insert("cacheScope".into(), json!("private"));
            }
        }
        result
    }
}

/// Every revision this server speaks, newest first.
fn supported_versions() -> Vec<&'static str> {
    MODERN_VERSIONS
        .into_iter()
        .chain(PROTOCOL_VERSIONS)
        .collect()
}

/// A request naming a revision this server doesn't speak: says which it does.
fn unsupported(id: Value, requested: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": UNSUPPORTED_PROTOCOL_VERSION,
            "message": format!("unsupported protocol version {requested:?}"),
            "data": { "supported": supported_versions(), "requested": requested },
        },
    })
}

fn server_info() -> Value {
    json!({
        "name": "deadbolt",
        "title": "Shuvbolt",
        "version": crate::client::version(),
    })
}

async fn dispatch(paths: &Paths, method: &str, params: &Value) -> Result<Value, RpcError> {
    match method {
        "initialize" => Ok(initialize(params)),
        "server/discover" => Ok(json!({
            "supportedVersions": supported_versions(),
            "capabilities": { "tools": { "listChanged": false } },
            "instructions": INSTRUCTIONS,
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools::list() })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| RpcError::invalid_params("tools/call needs a tool name"))?;
            let arguments = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(arguments @ Value::Object(_)) => arguments.clone(),
                Some(_) => return Err(RpcError::invalid_params("arguments must be an object")),
            };
            tools::call(paths, name, &arguments).await
        }
        _ => Err(RpcError {
            code: METHOD_NOT_FOUND,
            message: format!("no method {method:?}"),
        }),
    }
}

fn initialize(params: &Value) -> Value {
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = PROTOCOL_VERSIONS
        .iter()
        .find(|v| Some(**v) == asked)
        .unwrap_or(&PROTOCOL_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": server_info(),
        "instructions": INSTRUCTIONS,
    })
}

fn failure(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}
