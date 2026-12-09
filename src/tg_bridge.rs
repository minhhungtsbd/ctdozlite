//! Telegram ↔ Zalo bidirectional bridge and history sync (`--tg-bridge` and GUI sync).
//!
//! Architecture:
//! - One Telegram Forum Supergroup mirrors all non-excluded Zalo conversations (1 conversation = 1 Topic).
//! - Persistent SQLite tables (`tg_topic_map`, `tg_msg_map`) keep 1-to-1 topic mappings and
//!   idempotent message mappings (preventing duplicates and preserving reply chains).
//! - Large files (>48 MiB on standard Telegram Bot API) are automatically split into numbered
//!   binary parts (`.part001`, `.part002`, ...) with SHA-256 checksums for lossless reassembly.
//! - Consecutive photo messages from the same sender are grouped into Telegram media albums
//!   (`sendMediaGroup`, up to 10 photos per batch) to preserve album layout and save rate-limit slots.
//! - Every Telegram API call handles HTTP 429 `retry_after` backoff, transient retries, and
//!   deleted-topic recovery without losing messages.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `"<tg_chat_id>:<zalo_thread_id>,..."` (tg side may be `chat_id/topic_id`).
pub type TopicMap = HashMap<String, String>;

/// Default 10 GiB local transfer buffer quota.
pub const DEFAULT_QUOTA_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Maximum direct single-file upload size on standard Telegram Bot API (48 MiB safety ceiling under 50 MB).
pub const TELEGRAM_DIRECT_MAX_BYTES: usize = 48 * 1024 * 1024;

/// Default chunk size when splitting oversized files for Telegram Bot API (45 MiB).
pub const DEFAULT_CHUNK_SIZE_MB: u64 = 45;

/// Default delay between Telegram API calls during history backfill (3.2 s ≈ 18.7 msgs/min < 20/min group limit).
pub const DEFAULT_BACKFILL_DELAY_MS: u64 = 3200;

/// Maximum number of photos allowed by Telegram in a single `sendMediaGroup` call.
pub const MAX_ALBUM_BATCH_SIZE: usize = 10;

/// Forum topic icon colors matching Zalo conversation types.
const TOPIC_COLOR_DM: i32 = 0x6FB9F0;
const TOPIC_COLOR_GROUP: i32 = 0xFF93B2;

fn default_true() -> bool {
    true
}

fn default_chunk_size_mb() -> u64 {
    DEFAULT_CHUNK_SIZE_MB
}

fn default_backfill_delay_ms() -> u64 {
    DEFAULT_BACKFILL_DELAY_MS
}

/// Persistent GUI/worker configuration for Telegram 2-way sync and history backfill.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TgSyncConfig {
    /// Master switch for background realtime sync inside the GUI worker.
    pub enabled: bool,
    /// Bot token issued by `@BotFather` (redacted in `Debug`).
    pub bot_token: String,
    /// Target Telegram Forum Supergroup ID (negative, e.g. `-1001234567890`).
    pub group_id: String,
    /// Optional Telegram user ID allowed to send messages back to Zalo (`0` = any non-bot user in the group).
    pub owner_id: i64,
    /// `true` = bidirectional (`Zalo <-> Telegram`); `false` = 1-way backup (`Zalo -> Telegram`).
    #[serde(default = "default_true")]
    pub two_way: bool,
    /// Download and forward photos, albums, videos, voice notes, and documents.
    #[serde(default = "default_true")]
    pub sync_media: bool,
    /// Mirror muted Zalo conversations silently (`disable_notification = true`).
    #[serde(default = "default_true")]
    pub mute_silent: bool,
    /// Zalo `thread_id` values excluded from both realtime sync and history backfill.
    pub excluded_threads: HashSet<String>,
    /// Delay in milliseconds between Telegram API calls during history backfill.
    #[serde(default = "default_backfill_delay_ms")]
    pub backfill_delay_ms: u64,
    /// Chunk size in MiB when splitting files larger than 48 MiB (clamped to `10..=48`).
    #[serde(default = "default_chunk_size_mb")]
    pub chunk_size_mb: u64,
}

impl Default for TgSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            group_id: String::new(),
            owner_id: 0,
            two_way: true,
            sync_media: true,
            mute_silent: true,
            excluded_threads: HashSet::new(),
            backfill_delay_ms: DEFAULT_BACKFILL_DELAY_MS,
            chunk_size_mb: DEFAULT_CHUNK_SIZE_MB,
        }
    }
}

impl std::fmt::Debug for TgSyncConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TgSyncConfig")
            .field("enabled", &self.enabled)
            .field("bot_token", &if self.bot_token.is_empty() { "<empty>" } else { "<redacted>" })
            .field("group_id", &self.group_id)
            .field("owner_id", &self.owner_id)
            .field("two_way", &self.two_way)
            .field("sync_media", &self.sync_media)
            .field("mute_silent", &self.mute_silent)
            .field("excluded_count", &self.excluded_threads.len())
            .field("backfill_delay_ms", &self.backfill_delay_ms)
            .field("chunk_size_mb", &self.chunk_size_mb)
            .finish()
    }
}

impl TgSyncConfig {
    /// Returns `true` when bot token and group ID are populated.
    pub fn has_credentials(&self) -> bool {
        !self.bot_token.trim().is_empty() && !self.group_id.trim().is_empty()
    }

    /// Returns `true` when `thread_id` is excluded by the user.
    pub fn is_excluded(&self, thread_id: &str) -> bool {
        self.excluded_threads.contains(thread_id)
    }

    /// Safe chunk size in bytes (10 MiB ..= 48 MiB).
    pub fn chunk_size_bytes(&self) -> usize {
        (self.chunk_size_mb.clamp(10, 48) as usize) * 1024 * 1024
    }

    /// Safe backfill delay in milliseconds (500 ms ..= 15000 ms).
    pub fn normalized_backfill_delay_ms(&self) -> u64 {
        self.backfill_delay_ms.clamp(500, 15_000)
    }
}

/// Persistent 1-to-1 mapping between a Zalo conversation and a Telegram Forum Topic.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TgTopicMapping {
    pub thread_id: String,
    pub tg_chat_id: String,
    pub tg_topic_id: i64,
    pub thread_name: String,
    pub is_group: bool,
    pub updated_at: i64,
}

/// Diagnostic summary returned by [`TgClient::verify_connection`].
#[derive(Debug, Clone)]
pub struct TgVerifyReport {
    pub bot_username: String,
    pub group_title: String,
    pub is_forum: bool,
    pub can_manage_topics: bool,
}

/// Live progress event emitted during history backfill.
#[derive(Debug, Clone)]
pub struct TgBackfillProgress {
    pub active: bool,
    pub current_thread: String,
    pub done_msgs: usize,
    pub total_msgs: usize,
    pub done_threads: usize,
    pub total_threads: usize,
    pub summary: Option<String>,
}

/// Parse `"<tg_chat_id>[/<topic_id>]:<zalo_thread_id>,..."` pairs for CLI `--tg-bridge`.
pub fn parse_topic_map(s: &str) -> TopicMap {
    let mut m = TopicMap::new();
    for pair in s.split(',') {
        if let Some((a, b)) = pair.split_once(':') {
            let (a, b) = (a.trim().to_string(), b.trim().to_string());
            if !a.is_empty() && !b.is_empty() {
                m.insert(a, b);
            }
        }
    }
    m
}

/// Compute a sanitized per-thread staging directory inside `data_dir/bridge/`.
pub fn bridge_dir(data_dir: &Path, thread_id: &str) -> PathBuf {
    let safe: String = thread_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    data_dir.join("bridge").join(safe)
}

/// Sanitize an untrusted attachment filename for safe local writes and Telegram uploads.
pub fn sanitize_filename(name: &str, fallback: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Split `bytes` into numbered parts `(part_filename, slice)` of at most `chunk_size` bytes.
pub fn split_bytes_into_chunks<'a>(
    base_name: &str,
    bytes: &'a [u8],
    chunk_size: usize,
) -> Vec<(String, &'a [u8])> {
    let step = chunk_size.max(1);
    let safe = sanitize_filename(base_name, "file.bin");
    if bytes.is_empty() {
        return vec![(format!("{safe}.part001"), bytes)];
    }
    bytes
        .chunks(step)
        .enumerate()
        .map(|(idx, slice)| (format!("{safe}.part{:03}", idx + 1), slice))
        .collect()
}

/// Parse Telegram's `retry_after` seconds from a 429 error body or error message.
pub fn parse_retry_after(err_text: &str) -> Option<u64> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(err_text) {
        if v.get("error_code").and_then(|c| c.as_i64()) == Some(429) {
            return Some(
                v.pointer("/parameters/retry_after")
                    .and_then(|r| r.as_u64())
                    .unwrap_or(5),
            );
        }
    }
    let lower = err_text.to_ascii_lowercase();
    if let Some(pos) = lower.find("retry_after") {
        let rest = &err_text[pos + "retry_after".len()..];
        let digits: String = rest
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(sec) = digits.parse::<u64>() {
            return Some(sec);
        }
    }
    if lower.contains("429") || lower.contains("too many requests") {
        if let Some(pos) = lower.find("retry after ") {
            let rest = &err_text[pos + "retry after ".len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(sec) = digits.parse::<u64>() {
                return Some(sec);
            }
        }
        return Some(5);
    }
    None
}

/// Returns `true` when Telegram rejects a send because the forum topic no longer exists.
pub fn is_topic_deleted_err(err_text: &str) -> bool {
    let lower = err_text.to_ascii_lowercase();
    lower.contains("message thread not found")
        || lower.contains("topic_deleted")
        || lower.contains("topic_closed")
}

/// Returns `true` when an error is likely transient (HTTP 5xx or network timeout).
fn is_transient_err(err_text: &str) -> bool {
    let lower = err_text.to_ascii_lowercase();
    lower.contains("500")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("504")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("connection reset")
        || lower.contains("broken pipe")
}

/// Sleep for `duration`, waking early if `cancel` is signalled.
pub async fn cancellable_sleep(duration: Duration, cancel: Option<&AtomicBool>) -> bool {
    let start = tokio::time::Instant::now();
    while start.elapsed() < duration {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return false;
        }
        let rem = duration.saturating_sub(start.elapsed());
        tokio::time::sleep(rem.min(Duration::from_millis(200))).await;
    }
    !cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BridgeFile {
    pub msg_id: String,
    pub thread_id: String,
    pub path: String,
    pub tg_file_id: String,
    pub zalo_url: String,
    pub bytes: u64,
    pub offset: u64,
    pub done: bool,
    pub last_access: i64,
}

/// Ensure `bytes_needed` fit in quota: LRU-evict finished files (oldest
/// `last_access` first) until usage drops to 70%, skipping in-progress ones.
/// Returns Err when even empty quota cannot fit (single file too big).
pub fn ensure_quota(
    store: &mut crate::store::MessageStore,
    quota_bytes: u64,
    bytes_needed: u64,
) -> Result<()> {
    if bytes_needed > quota_bytes {
        anyhow::bail!("file quá lớn cho quota ({bytes_needed} > {quota_bytes} byte)");
    }
    let mut files = store.bridge_files_all()?;
    let mut used: u64 = files.iter().map(|f| f.bytes).sum();
    if used + bytes_needed <= quota_bytes {
        return Ok(());
    }
    files.sort_by_key(|f| f.last_access);
    let target = quota_bytes * 70 / 100;
    for f in files {
        if used + bytes_needed <= target {
            break;
        }
        if !f.done {
            continue;
        }
        let _ = std::fs::remove_file(&f.path);
        store.bridge_file_delete(&f.msg_id)?;
        used = used.saturating_sub(f.bytes);
    }
    if used + bytes_needed > quota_bytes {
        anyhow::bail!("quota đầy ngay cả sau khi xả LRU");
    }
    Ok(())
}

/// Telegram upload kind selected from Zalo message type and file extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TgMediaKind {
    Photo,
    Video,
    Voice,
    Document,
}

/// Minimal, zero-extra-dependency Telegram Bot API client with explicit timeouts.
#[derive(Clone)]
pub struct TgClient {
    pub base: String,
    pub token: String,
    client: reqwest::Client,
    upload_client: reqwest::Client,
}

impl std::fmt::Debug for TgClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TgClient")
            .field("base", &self.base)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl TgClient {
    /// Build a Telegram Bot API client with bounded connect/request/upload timeouts.
    pub fn new(token: &str) -> Result<Self> {
        if token.trim().is_empty() {
            anyhow::bail!("thiếu Telegram Bot Token");
        }
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(45))
            .build()?;
        let upload_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(180))
            .build()?;
        Ok(Self {
            base: "https://api.telegram.org".into(),
            token: token.trim().to_string(),
            client,
            upload_client,
        })
    }

    fn url(&self, method: &str) -> String {
        format!("{}/bot{}/{method}", self.base, self.token)
    }

    fn format_tg_err(method: &str, v: &serde_json::Value) -> anyhow::Error {
        let code = v.get("error_code").and_then(|c| c.as_i64()).unwrap_or(0);
        let desc = v
            .get("description")
            .and_then(|d| d.as_str())
            .unwrap_or("unknown error");
        if let Some(ra) = v.pointer("/parameters/retry_after").and_then(|r| r.as_u64()) {
            anyhow::anyhow!("telegram {method} error {code} (retry_after={ra}): {desc}")
        } else {
            anyhow::anyhow!("telegram {method} error {code}: {desc}")
        }
    }

    /// Verify bot token, target supergroup forum status, and Manage Topics admin right.
    pub async fn verify_connection(&self, group_id: &str) -> Result<TgVerifyReport> {
        let me_resp = self.client.get(self.url("getMe")).send().await?;
        let me_v: serde_json::Value = me_resp.json().await?;
        if me_v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err("getMe", &me_v));
        }
        let bot_id = me_v
            .pointer("/result/id")
            .and_then(|i| i.as_i64())
            .unwrap_or(0);
        let bot_username = me_v
            .pointer("/result/username")
            .and_then(|u| u.as_str())
            .unwrap_or("bot")
            .to_string();

        let chat_resp = self
            .client
            .get(self.url("getChat"))
            .query(&[("chat_id", group_id.trim())])
            .send()
            .await?;
        let chat_v: serde_json::Value = chat_resp.json().await?;
        if chat_v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err("getChat", &chat_v));
        }
        let group_title = chat_v
            .pointer("/result/title")
            .and_then(|t| t.as_str())
            .unwrap_or(group_id)
            .to_string();
        let is_forum = chat_v
            .pointer("/result/is_forum")
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

        let mut can_manage_topics = false;
        if bot_id > 0 {
            if let Ok(m_resp) = self
                .client
                .get(self.url("getChatMember"))
                .query(&[
                    ("chat_id", group_id.trim()),
                    ("user_id", &bot_id.to_string()),
                ])
                .send()
                .await
            {
                if let Ok(mv) = m_resp.json::<serde_json::Value>().await {
                    let status = mv
                        .pointer("/result/status")
                        .and_then(|s| s.as_str())
                        .unwrap_or("");
                    let manage = mv
                        .pointer("/result/can_manage_topics")
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false);
                    can_manage_topics = status == "creator" || (status == "administrator" && manage);
                }
            }
        }

        Ok(TgVerifyReport {
            bot_username,
            group_title,
            is_forum,
            can_manage_topics,
        })
    }

    pub async fn get_updates(&self, offset: i64, timeout_secs: u64) -> Result<Vec<TgUpdate>> {
        let resp = self
            .client
            .get(self.url("getUpdates"))
            .timeout(Duration::from_secs(timeout_secs + 15))
            .query(&[
                ("offset", offset.to_string()),
                ("timeout", timeout_secs.to_string()),
            ])
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("telegram getUpdates HTTP {}", resp.status());
        }
        let v: serde_json::Value = resp.json().await?;
        if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err("getUpdates", &v));
        }
        let out = v
            .get("result")
            .and_then(|r| r.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|u| serde_json::from_value::<TgUpdate>(u.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();
        Ok(out)
    }

    /// Create a forum topic with default color, returning its `message_thread_id`.
    pub async fn create_topic(&self, chat: &str, name: &str) -> Result<i64> {
        self.create_topic_with_color(chat, name, None).await
    }

    /// Create a forum topic with optional icon color (DM vs Group distinction).
    pub async fn create_topic_with_color(
        &self,
        chat: &str,
        name: &str,
        icon_color: Option<i32>,
    ) -> Result<i64> {
        let clean_name: String = name.trim().chars().take(120).collect();
        let clean_name = if clean_name.is_empty() {
            "Hội thoại Zalo".to_string()
        } else {
            clean_name
        };
        let mut body = serde_json::json!({"chat_id": chat, "name": clean_name});
        if let Some(c) = icon_color {
            body["icon_color"] = c.into();
        }
        let resp = self
            .client
            .post(self.url("createForumTopic"))
            .json(&body)
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err("createForumTopic", &v));
        }
        v.pointer("/result/message_thread_id")
            .and_then(|m| m.as_i64())
            .ok_or_else(|| anyhow::anyhow!("createForumTopic: thiếu message_thread_id"))
    }

    /// Rename an existing forum topic; ignores `TOPIC_NOT_MODIFIED`.
    pub async fn edit_topic_name(&self, chat: &str, topic_id: i64, name: &str) -> Result<()> {
        let clean_name: String = name.trim().chars().take(120).collect();
        if clean_name.is_empty() {
            return Ok(());
        }
        let body = serde_json::json!({
            "chat_id": chat,
            "message_thread_id": topic_id,
            "name": clean_name,
        });
        let resp = self
            .client
            .post(self.url("editForumTopic"))
            .json(&body)
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
            return Ok(());
        }
        let err = Self::format_tg_err("editForumTopic", &v);
        if err.to_string().to_ascii_lowercase().contains("not_modified")
            || err.to_string().to_ascii_lowercase().contains("not modified")
        {
            return Ok(());
        }
        Err(err)
    }

    /// True if chat is a forum supergroup (topics available).
    pub async fn is_forum(&self, chat: &str) -> bool {
        let resp = match self
            .client
            .get(self.url("getChat"))
            .query(&[("chat_id", chat)])
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return false,
        };
        let v: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        v.pointer("/result/is_forum")
            .and_then(|b| b.as_bool())
            .unwrap_or(false)
    }

    pub async fn send_text(
        &self,
        chat: &str,
        thread: Option<i64>,
        text: &str,
        reply_to: Option<i64>,
    ) -> Result<i64> {
        self.send_text_opts(chat, thread, text, reply_to, false)
            .await
    }

    /// Send a text message (truncating safely at Telegram's 4096-char ceiling) with optional silent flag.
    pub async fn send_text_opts(
        &self,
        chat: &str,
        thread: Option<i64>,
        text: &str,
        reply_to: Option<i64>,
        silent: bool,
    ) -> Result<i64> {
        let safe_text: String = text.chars().take(4090).collect();
        let mut body = serde_json::json!({
            "chat_id": chat,
            "text": safe_text,
            "disable_notification": silent,
        });
        if let Some(t) = thread.filter(|&id| id > 0) {
            body["message_thread_id"] = t.into();
        }
        if let Some(r) = reply_to.filter(|&id| id > 0) {
            body["reply_parameters"] = serde_json::json!({
                "message_id": r,
                "allow_sending_without_reply": true,
            });
        }
        let resp = self
            .client
            .post(self.url("sendMessage"))
            .json(&body)
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        Self::msg_id("sendMessage", &v)
    }

    /// Guess MIME from extension (offline-safe, no extra deps).
    pub fn guess_mime(path: &Path) -> String {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "gif" => "image/gif",
            "webp" => "image/webp",
            "mp4" | "m4v" => "video/mp4",
            "mov" => "video/quicktime",
            "webm" => "video/webm",
            "ogg" | "opus" => "audio/ogg",
            "m4a" | "aac" => "audio/mp4",
            "mp3" => "audio/mpeg",
            "wav" => "audio/wav",
            "pdf" => "application/pdf",
            "zip" => "application/zip",
            _ => "application/octet-stream",
        }
        .to_string()
    }

    /// Hand-built `multipart/form-data` supporting one or more binary file parts.
    fn multipart_parts(
        boundary: &str,
        fields: &[(&str, &str)],
        files: &[(&str, &str, &str, &[u8])],
    ) -> Vec<u8> {
        let total_bytes: usize = files.iter().map(|f| f.3.len() + 256).sum();
        let mut b = Vec::with_capacity(total_bytes + 512);
        for (k, v) in fields {
            b.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
                )
                .as_bytes(),
            );
        }
        for (field, fname, mime, bytes) in files {
            b.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{fname}\"\r\nContent-Type: {mime}\r\n\r\n"
                )
                .as_bytes(),
            );
            b.extend_from_slice(bytes);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        b
    }

    /// Upload in-memory bytes via `sendPhoto`, `sendVideo`, `sendVoice`, or `sendDocument`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_bytes_media(
        &self,
        chat: &str,
        thread: Option<i64>,
        fname: &str,
        bytes: &[u8],
        caption: &str,
        kind: TgMediaKind,
        reply_to: Option<i64>,
        silent: bool,
    ) -> Result<(i64, String)> {
        let safe_fname = sanitize_filename(fname, "file.bin");
        let safe_cap: String = caption.chars().take(1020).collect();
        let mime = Self::guess_mime(Path::new(&safe_fname));
        let boundary = format!(
            "zbolt{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let thread_s = thread.filter(|&id| id > 0).map(|t| t.to_string());
        let reply_json = reply_to.filter(|&id| id > 0).map(|r| {
            serde_json::json!({
                "message_id": r,
                "allow_sending_without_reply": true,
            })
            .to_string()
        });
        let silent_s = if silent { "true" } else { "false" };

        let mut fields: Vec<(&str, &str)> = vec![
            ("chat_id", chat),
            ("caption", &safe_cap),
            ("disable_notification", silent_s),
        ];
        if let Some(ref ts) = thread_s {
            fields.push(("message_thread_id", ts));
        }
        if let Some(ref rj) = reply_json {
            fields.push(("reply_parameters", rj));
        }

        let (method, field_name) = match kind {
            TgMediaKind::Photo => ("sendPhoto", "photo"),
            TgMediaKind::Video => ("sendVideo", "video"),
            TgMediaKind::Voice => ("sendVoice", "voice"),
            TgMediaKind::Document => ("sendDocument", "document"),
        };
        let body = Self::multipart_parts(
            &boundary,
            &fields,
            &[(field_name, &safe_fname, &mime, bytes)],
        );
        let resp = self
            .upload_client
            .post(self.url(method))
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        let mid = Self::msg_id(method, &v)?;
        let fid = v
            .pointer("/result/photo")
            .and_then(|arr| arr.as_array())
            .and_then(|arr| arr.last())
            .and_then(|p| p.get("file_id"))
            .or_else(|| v.pointer("/result/video/file_id"))
            .or_else(|| v.pointer("/result/voice/file_id"))
            .or_else(|| v.pointer("/result/document/file_id"))
            .and_then(|f| f.as_str())
            .unwrap_or("")
            .to_string();
        Ok((mid, fid))
    }

    /// Send a batch of 2..=10 photos as one native Telegram album (`sendMediaGroup`).
    pub async fn send_media_group_photos(
        &self,
        chat: &str,
        thread: Option<i64>,
        items: &[(String, Vec<u8>)],
        caption: &str,
        reply_to: Option<i64>,
        silent: bool,
    ) -> Result<Vec<i64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let safe_cap: String = caption.chars().take(1020).collect();
        let mut media_arr = Vec::with_capacity(items.len());
        let mut attach_names = Vec::with_capacity(items.len());
        let mut mimes = Vec::with_capacity(items.len());
        for (i, (fname, _)) in items.iter().enumerate() {
            let attach = format!("photo{i}");
            let mut obj = serde_json::json!({
                "type": "photo",
                "media": format!("attach://{attach}"),
            });
            if i == 0 && !safe_cap.is_empty() {
                obj["caption"] = serde_json::Value::String(safe_cap.clone());
            }
            media_arr.push(obj);
            attach_names.push(attach);
            mimes.push(Self::guess_mime(Path::new(fname)));
        }
        let media_json = serde_json::to_string(&media_arr)?;
        let thread_s = thread.filter(|&id| id > 0).map(|t| t.to_string());
        let reply_json = reply_to.filter(|&id| id > 0).map(|r| {
            serde_json::json!({
                "message_id": r,
                "allow_sending_without_reply": true,
            })
            .to_string()
        });
        let silent_s = if silent { "true" } else { "false" };
        let mut fields: Vec<(&str, &str)> = vec![
            ("chat_id", chat),
            ("media", &media_json),
            ("disable_notification", silent_s),
        ];
        if let Some(ref ts) = thread_s {
            fields.push(("message_thread_id", ts));
        }
        if let Some(ref rj) = reply_json {
            fields.push(("reply_parameters", rj));
        }
        let mut files: Vec<(&str, &str, &str, &[u8])> = Vec::with_capacity(items.len());
        for (i, (fname, bytes)) in items.iter().enumerate() {
            files.push((&attach_names[i], fname.as_str(), &mimes[i], bytes.as_slice()));
        }
        let boundary = format!(
            "zboltgrp{:x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let body = Self::multipart_parts(&boundary, &fields, &files);
        let resp = self
            .upload_client
            .post(self.url("sendMediaGroup"))
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err("sendMediaGroup", &v));
        }
        let ids = v
            .get("result")
            .and_then(|r| r.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("message_id").and_then(|id| id.as_i64()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(ids)
    }

    pub async fn send_file(
        &self,
        chat: &str,
        thread: Option<i64>,
        path: &Path,
        caption: &str,
        is_photo: bool,
    ) -> Result<(i64, String)> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("đọc file bridge {}", path.display()))?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin");
        let kind = if is_photo {
            TgMediaKind::Photo
        } else {
            TgMediaKind::Document
        };
        self.send_bytes_media(chat, thread, fname, &bytes, caption, kind, None, false)
            .await
    }

    /// Download a file by Telegram `file_id` (standard Bot API limit: 20 MB).
    pub async fn download_tg_file(&self, file_id: &str) -> Result<(String, Vec<u8>)> {
        let resp = self
            .client
            .get(self.url("getFile"))
            .query(&[("file_id", file_id)])
            .send()
            .await?;
        let v: serde_json::Value = resp.json().await?;
        if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err("getFile", &v));
        }
        let fp = v
            .pointer("/result/file_path")
            .and_then(|p| p.as_str())
            .ok_or_else(|| anyhow::anyhow!("getFile: thiếu file_path"))?;
        let durl = format!("{}/file/bot{}/{}", self.base, self.token, fp);
        let dl_resp = self.upload_client.get(&durl).send().await?;
        if !dl_resp.status().is_success() {
            anyhow::bail!("tải file Telegram HTTP {}", dl_resp.status());
        }
        let bytes = dl_resp.bytes().await?.to_vec();
        let name = fp.rsplit('/').next().unwrap_or("file.bin").to_string();
        Ok((name, bytes))
    }

    fn msg_id(method: &str, v: &serde_json::Value) -> Result<i64> {
        if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
            return Err(Self::format_tg_err(method, v));
        }
        v.get("result")
            .and_then(|r| r.get("message_id"))
            .and_then(|m| m.as_i64())
            .ok_or_else(|| anyhow::anyhow!("telegram {method}: thiếu message_id"))
    }
}

/// Execute a Telegram API future with full HTTP 429 `retry_after` and transient backoff handling.
pub async fn retry_tg_call<T, F, Fut>(
    cancel: Option<&AtomicBool>,
    mut f: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut transient_wait_ms = 1000u64;
    for attempt in 0..6 {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            anyhow::bail!("đã hủy đồng bộ");
        }
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                let s = e.to_string();
                if attempt == 5 {
                    return Err(e);
                }
                if let Some(ra_secs) = parse_retry_after(&s) {
                    let wait = Duration::from_secs(ra_secs.min(120) + 1);
                    if !cancellable_sleep(wait, cancel).await {
                        anyhow::bail!("đã hủy đồng bộ khi chờ rate-limit Telegram");
                    }
                    continue;
                }
                if is_transient_err(&s) {
                    let wait = Duration::from_millis(transient_wait_ms);
                    transient_wait_ms = (transient_wait_ms * 2).min(16_000);
                    if !cancellable_sleep(wait, cancel).await {
                        anyhow::bail!("đã hủy đồng bộ");
                    }
                    continue;
                }
                return Err(e);
            }
        }
    }
    unreachable!()
}

/// Outbound Telegram job — queued to preserve order + survive rate-limits (CLI `--tg-bridge`).
#[derive(Debug, Clone)]
pub enum TgJob {
    Text {
        chat: String,
        thread: Option<i64>,
        text: String,
        reply_to: Option<i64>,
    },
    File {
        chat: String,
        thread: Option<i64>,
        path: String,
        caption: String,
        is_photo: bool,
    },
}

impl TgJob {
    fn key(&self) -> String {
        match self {
            TgJob::Text { chat, thread, .. } => format!("{chat}:{}", thread.unwrap_or(0)),
            TgJob::File { chat, thread, .. } => format!("{chat}:{}", thread.unwrap_or(0)),
        }
    }
}

/// Serial sender: 1 worker, FIFO per chat+thread, retry with backoff on 429/5xx.
pub async fn flush_queue(tg: &TgClient, jobs: Vec<TgJob>, dry_run: bool) -> Vec<i64> {
    let mut order: Vec<String> = Vec::new();
    let mut by_key: HashMap<String, Vec<TgJob>> = HashMap::new();
    for j in jobs {
        let k = j.key();
        if !by_key.contains_key(&k) {
            order.push(k.clone());
        }
        by_key.entry(k).or_default().push(j);
    }
    let mut out = Vec::new();
    for k in order {
        let list = by_key.remove(&k).unwrap_or_default();
        for job in list {
            let r = send_job_with_retry(tg, &job, dry_run).await;
            match r {
                Ok(mid) => out.push(mid),
                Err(e) => {
                    eprintln!("[bridge] tg send FAIL {k}: {e}");
                    out.push(0);
                }
            }
        }
    }
    out
}

async fn send_job_with_retry(tg: &TgClient, job: &TgJob, dry_run: bool) -> Result<i64> {
    if dry_run {
        match job {
            TgJob::Text {
                chat, thread, text, ..
            } => {
                println!(
                    "[bridge dry] TG.send chat={chat} topic={thread:?} :: {}",
                    text.chars().take(80).collect::<String>()
                );
            }
            TgJob::File {
                chat,
                thread,
                path,
                caption,
                ..
            } => {
                println!("[bridge dry] TG.sendFile chat={chat} topic={thread:?} {path} :: {caption}");
            }
        }
        return Ok(-1);
    }
    retry_tg_call(None, || async {
        match job {
            TgJob::Text {
                chat,
                thread,
                text,
                reply_to,
            } => tg.send_text(chat, *thread, text, *reply_to).await,
            TgJob::File {
                chat,
                thread,
                path,
                caption,
                is_photo,
            } => tg
                .send_file(chat, *thread, Path::new(path), caption, *is_photo)
                .await
                .map(|(mid, _)| mid),
        }
    })
    .await
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgUpdate {
    #[serde(default)]
    pub update_id: i64,
    pub message: Option<TgMessage>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgReplyTo {
    #[serde(default)]
    pub message_id: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgMessage {
    #[serde(default)]
    pub message_id: i64,
    /// Forum Topic ID — Telegram Bot API places this on `Message`, not on `Chat`.
    #[serde(default)]
    pub message_thread_id: Option<i64>,
    #[serde(default)]
    pub reply_to_message: Option<TgReplyTo>,
    #[serde(default)]
    pub chat: TgChat,
    #[serde(default)]
    pub from: Option<TgUser>,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub caption: String,
    pub photo: Option<Vec<TgPhoto>>,
    pub document: Option<TgDoc>,
    pub video: Option<TgDoc>,
    pub voice: Option<TgDoc>,
    pub audio: Option<TgDoc>,
}

impl TgMessage {
    /// Resolve the Forum Topic ID from top-level `message_thread_id` (falling back to legacy `chat.message_thread_id`).
    pub fn effective_topic_id(&self) -> Option<i64> {
        self.message_thread_id.or(self.chat.message_thread_id)
    }

    /// Extract the highest-priority downloadable attachment `(file_id, default_filename)`.
    pub fn primary_attachment(&self) -> Option<(String, String)> {
        if let Some(p) = self.photo.as_ref().and_then(|v| v.last()) {
            if !p.file_id.is_empty() {
                return Some((p.file_id.clone(), format!("photo_{}.jpg", self.message_id)));
            }
        }
        if let Some(v) = self.video.as_ref().filter(|d| !d.file_id.is_empty()) {
            let name = if v.file_name.is_empty() {
                format!("video_{}.mp4", self.message_id)
            } else {
                v.file_name.clone()
            };
            return Some((v.file_id.clone(), name));
        }
        if let Some(v) = self.voice.as_ref().filter(|d| !d.file_id.is_empty()) {
            return Some((v.file_id.clone(), format!("voice_{}.ogg", self.message_id)));
        }
        if let Some(a) = self.audio.as_ref().filter(|d| !d.file_id.is_empty()) {
            let name = if a.file_name.is_empty() {
                format!("audio_{}.mp3", self.message_id)
            } else {
                a.file_name.clone()
            };
            return Some((a.file_id.clone(), name));
        }
        if let Some(d) = self.document.as_ref().filter(|d| !d.file_id.is_empty()) {
            let name = if d.file_name.is_empty() {
                format!("file_{}.bin", self.message_id)
            } else {
                d.file_name.clone()
            };
            return Some((d.file_id.clone(), name));
        }
        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgChat {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub message_thread_id: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgUser {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub is_bot: bool,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub username: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgPhoto {
    #[serde(default)]
    pub file_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TgDoc {
    #[serde(default)]
    pub file_id: String,
    #[serde(default)]
    pub file_name: String,
}

/// Split `"<chat>[/<topic>]..."` key into chat id + optional topic.
pub fn split_tg_target(key: &str) -> (String, Option<i64>) {
    if let Some((c, t)) = key.split_once('/') {
        (c.to_string(), t.parse::<i64>().ok())
    } else {
        (key.to_string(), None)
    }
}

/// Collect ordered candidate media URLs for a Zalo message (`HD -> normal -> thumb`), deduplicated.
pub fn extract_media_candidates(msg: &crate::chat::ChatMessage) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut push_unique = |u: &str| {
        let trimmed = u.trim();
        if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            && !urls.iter().any(|existing| existing == trimmed)
        {
            urls.push(trimmed.to_string());
        }
    };

    if let Some(ref src) = msg.history_source {
        for key in ["hdUrl", "oriUrl", "href", "normalUrl", "url", "thumb"] {
            if let Some(u) = src.get(key).and_then(|v| v.as_str()) {
                push_unique(u);
            }
            if let Some(u) = src
                .get("content")
                .and_then(|c| c.get(key))
                .and_then(|v| v.as_str())
            {
                push_unique(u);
            }
        }
    }
    if let Some(ref u) = msg.link_url {
        push_unique(u);
    }
    if let Some(ref u) = msg.link_thumb {
        push_unique(u);
    }
    urls
}

/// Infer filename and Telegram media kind for a Zalo message + resolved URL.
pub fn classify_zalo_media(msg: &crate::chat::ChatMessage, url: &str) -> (String, TgMediaKind) {
    let raw_name = msg
        .link_title
        .as_deref()
        .filter(|t| !t.trim().is_empty() && t.contains('.'))
        .or_else(|| {
            url.split(['?', '#'])
                .next()
                .and_then(|p| p.rsplit('/').next())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("attachment.bin");
    let ext = Path::new(raw_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let kind = match msg.kind {
        crate::message_model::MessageKind::Photo => TgMediaKind::Photo,
        crate::message_model::MessageKind::Video => TgMediaKind::Video,
        crate::message_model::MessageKind::Voice => TgMediaKind::Voice,
        crate::message_model::MessageKind::File => TgMediaKind::Document,
        _ => match ext.as_str() {
            "jpg" | "jpeg" | "png" | "webp" | "gif" => TgMediaKind::Photo,
            "mp4" | "mov" | "m4v" => TgMediaKind::Video,
            "ogg" | "opus" => TgMediaKind::Voice,
            _ => TgMediaKind::Document,
        },
    };

    let mut fname = sanitize_filename(raw_name, "attachment.bin");
    if !fname.contains('.') {
        match kind {
            TgMediaKind::Photo => fname.push_str(".jpg"),
            TgMediaKind::Video => fname.push_str(".mp4"),
            TgMediaKind::Voice => fname.push_str(".ogg"),
            TgMediaKind::Document => fname.push_str(".bin"),
        }
    }
    (fname, kind)
}

/// Download the first reachable URL from `candidates` using a bounded HTTP timeout.
pub async fn download_first_candidate(
    http: &reqwest::Client,
    candidates: &[String],
) -> Result<(String, Vec<u8>)> {
    let mut last_err = anyhow::anyhow!("không có URL media hợp lệ");
    for url in candidates {
        match http.get(url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if !b.is_empty() => return Ok((url.clone(), b.to_vec())),
                Ok(_) => last_err = anyhow::anyhow!("media tải về rỗng"),
                Err(e) => last_err = e.into(),
            },
            Ok(resp) => {
                last_err = anyhow::anyhow!("tải media HTTP {}", resp.status());
            }
            Err(e) => last_err = e.into(),
        }
    }
    Err(last_err)
}

/// Ensure a Telegram Forum Topic exists in `tg_topic_map` for `(thread_id, name, is_group)`.
/// Serialized by `topic_lock` so concurrent bursts never create duplicate topics.
pub async fn ensure_topic_for_thread(
    tg: &TgClient,
    db_path: &str,
    group_id: &str,
    thread_id: &str,
    thread_name: &str,
    is_group: bool,
    topic_lock: &tokio::sync::Mutex<()>,
    cancel: Option<&AtomicBool>,
) -> Result<i64> {
    let _guard = topic_lock.lock().await;
    let db_p = db_path.to_string();
    let tid_s = thread_id.to_string();
    let gid_s = group_id.to_string();
    let existing = tokio::task::spawn_blocking(move || {
        crate::store::MessageStore::open(&db_p)
            .ok()
            .and_then(|st| st.tg_topic_get(&tid_s))
            .filter(|m| m.tg_chat_id == gid_s && m.tg_topic_id > 0)
    })
    .await
    .unwrap_or(None);

    let label = format_topic_title(thread_name, thread_id, is_group);
    if let Some(m) = existing {
        if m.thread_name != label && !thread_name.trim().is_empty() {
            let _ = tg.edit_topic_name(group_id, m.tg_topic_id, &label).await;
            let mut updated = m.clone();
            updated.thread_name = label;
            updated.updated_at = crate::login::unix_now();
            let db_p2 = db_path.to_string();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(mut st) = crate::store::MessageStore::open(&db_p2) {
                    let _ = st.tg_topic_upsert(&updated);
                }
            })
            .await;
        }
        return Ok(m.tg_topic_id);
    }

    let color = if is_group {
        TOPIC_COLOR_GROUP
    } else {
        TOPIC_COLOR_DM
    };
    let topic_id = retry_tg_call(cancel, || {
        tg.create_topic_with_color(group_id, &label, Some(color))
    })
    .await?;

    let mapping = TgTopicMapping {
        thread_id: thread_id.to_string(),
        tg_chat_id: group_id.to_string(),
        tg_topic_id: topic_id,
        thread_name: label,
        is_group,
        updated_at: crate::login::unix_now(),
    };
    let db_p3 = db_path.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut st) = crate::store::MessageStore::open(&db_p3) {
            let _ = st.tg_topic_upsert(&mapping);
        }
    })
    .await;

    Ok(topic_id)
}

fn format_topic_title(thread_name: &str, thread_id: &str, is_group: bool) -> String {
    let base = if thread_name.trim().is_empty() {
        thread_id
    } else {
        thread_name.trim()
    };
    let prefix = if is_group { "👥 " } else { "💬 " };
    let mut s = format!("{prefix}{base}");
    s = s.chars().take(120).collect();
    s
}

/// Format a consistent header line (`Sender · HH:MM`) for Telegram messages.
fn format_msg_header(msg: &crate::chat::ChatMessage) -> String {
    let sender = if msg.is_outgoing {
        "Bạn"
    } else if msg.sender.trim().is_empty() {
        "Zalo"
    } else {
        msg.sender.trim()
    };
    if msg.time.trim().is_empty() {
        sender.to_string()
    } else {
        format!("{sender} · {}", msg.time.trim())
    }
}

/// Upload `bytes` to Telegram; files exceeding `TELEGRAM_DIRECT_MAX_BYTES` (48 MiB) are
/// automatically split into numbered `.partNNN` documents with SHA-256 checksums.
#[allow(clippy::too_many_arguments)]
pub async fn send_media_or_chunked(
    tg: &TgClient,
    chat: &str,
    topic_id: i64,
    fname: &str,
    bytes: &[u8],
    caption: &str,
    kind: TgMediaKind,
    reply_to: Option<i64>,
    silent: bool,
    chunk_size_bytes: usize,
    chunk_delay: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<i64> {
    if bytes.len() <= TELEGRAM_DIRECT_MAX_BYTES {
        let res = retry_tg_call(cancel, || {
            tg.send_bytes_media(
                chat,
                Some(topic_id),
                fname,
                bytes,
                caption,
                kind,
                reply_to,
                silent,
            )
        })
        .await;
        match res {
            Ok((mid, _)) => return Ok(mid),
            Err(e) if kind != TgMediaKind::Document && !is_topic_deleted_err(&e.to_string()) => {
                // Fallback to `sendDocument` if Telegram rejects a photo/video/voice format.
                let (mid, _) = retry_tg_call(cancel, || {
                    tg.send_bytes_media(
                        chat,
                        Some(topic_id),
                        fname,
                        bytes,
                        caption,
                        TgMediaKind::Document,
                        reply_to,
                        silent,
                    )
                })
                .await?;
                return Ok(mid);
            }
            Err(e) => return Err(e),
        }
    }

    // Oversized file (>48 MiB): split into numbered binary chunks for standard Telegram Bot API.
    let safe_name = sanitize_filename(fname, "file.bin");
    let total_mb = bytes.len() as f64 / (1024.0 * 1024.0);
    let digest = sha256_hex(bytes);
    let short_sha: String = digest.chars().take(16).collect();
    let chunks = split_bytes_into_chunks(&safe_name, bytes, chunk_size_bytes);
    let total_parts = chunks.len();
    let mut first_mid = 0i64;

    for (idx, (part_name, slice)) in chunks.into_iter().enumerate() {
        let part_no = idx + 1;
        let part_cap = if part_no == 1 {
            format!(
                "{caption}\n📦 [Phần {part_no}/{total_parts}] {safe_name} ({total_mb:.1} MB)\nGhép file Windows: copy /b \"{safe_name}.part*\" \"{safe_name}\"\nSHA256: {short_sha}…"
            )
        } else {
            format!("📦 [Phần {part_no}/{total_parts}] {safe_name} ({total_mb:.1} MB)")
        };
        let (mid, _) = retry_tg_call(cancel, || {
            tg.send_bytes_media(
                chat,
                Some(topic_id),
                &part_name,
                slice,
                &part_cap,
                TgMediaKind::Document,
                if part_no == 1 { reply_to } else { None },
                silent,
            )
        })
        .await?;
        if first_mid == 0 {
            first_mid = mid;
        }
        if part_no < total_parts && !cancellable_sleep(chunk_delay, cancel).await {
            anyhow::bail!("đã hủy khi đang đẩy các phần file lớn");
        }
    }
    Ok(first_mid)
}

fn wire_id_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => {
            let t = s.trim();
            (!t.is_empty() && t != "0").then(|| t.to_string())
        }
        serde_json::Value::Number(n) => {
            let s = n.to_string();
            (s != "0").then_some(s)
        }
        _ => None,
    }
}

/// Build all deduplication keys for a Zalo message so version upgrades, `out_<cid>` -> server
/// `msgId` reconciliation, and history re-hydration never re-sync an already-backed-up message.
pub(crate) fn message_dedup_keys(thread_id: &str, msg: &crate::chat::ChatMessage) -> Vec<String> {
    let mut keys: Vec<String> = Vec::with_capacity(7);
    let mut push_uniq = |k: String| {
        let trimmed = k.trim();
        if !trimmed.is_empty() && !keys.iter().any(|existing| existing == trimmed) {
            keys.push(trimmed.to_string());
        }
    };

    let id_t = msg.id.trim();
    if !id_t.is_empty() && !id_t.starts_with("local_") && !id_t.starts_with("tgzalo-") {
        push_uniq(id_t.to_string());
        if let Some(stripped) = id_t.strip_prefix("out_") {
            if !stripped.is_empty() {
                push_uniq(stripped.to_string());
            }
        }
    }
    let cid = msg.client_message_id.trim();
    if !cid.is_empty() {
        push_uniq(cid.to_string());
        push_uniq(format!("out_{cid}"));
    }
    if let Some(wid) = msg.wire_ref.server_id.as_ref().and_then(wire_id_to_string) {
        push_uniq(wid);
    }
    if let Some(wcid) = msg.wire_ref.client_id.as_ref().and_then(wire_id_to_string) {
        push_uniq(wcid.clone());
        push_uniq(format!("out_{wcid}"));
    }
    // Stable content+timestamp fingerprint (second precision) guards against ID format changes
    // across versions or backup re-imports for the same conversation.
    if msg.ts > 0 && !thread_id.trim().is_empty() {
        let ts_sec = crate::clock::normalize_ts_ms(msg.ts) / 1000;
        let payload = format!(
            "{}|{}|{}|{}|{}|{:?}",
            thread_id.trim(),
            if msg.is_outgoing { "1" } else { "0" },
            msg.text.trim(),
            msg.link_url.as_deref().unwrap_or("").trim(),
            msg.link_thumb.as_deref().unwrap_or("").trim(),
            msg.kind,
        );
        let h = sha256_hex(payload.as_bytes());
        let short_h: String = h.chars().take(16).collect();
        push_uniq(format!("fp:{}:{}:{short_h}", thread_id.trim(), ts_sec));
    }
    keys
}

/// Sync a chronological slice of Zalo messages for one thread to its Telegram Forum Topic.
///
/// - Skips messages already recorded in `tg_msg_map` or `tg_msg_dedup` (idempotent across ID formats).
/// - Groups consecutive photo messages from the same sender into native albums (up to 10 photos).
/// - Recovers automatically if the mapped Telegram topic was deleted manually.
/// - Respects `pace_delay` between Telegram API calls to stay safely below rate limits.
#[allow(clippy::too_many_arguments)]
pub async fn sync_thread_messages_to_tg<F>(
    tg: &TgClient,
    http: &reqwest::Client,
    cfg: &TgSyncConfig,
    db_path: &str,
    thread_id: &str,
    thread_name: &str,
    is_group: bool,
    is_muted: bool,
    messages: &[crate::chat::ChatMessage],
    pace_delay: Duration,
    topic_lock: &tokio::sync::Mutex<()>,
    cancel: Option<&AtomicBool>,
    mut on_msg_done: F,
) -> Result<usize>
where
    F: FnMut(usize),
{
    if cfg.is_excluded(thread_id) || messages.is_empty() {
        return Ok(0);
    }

    // Filter out already-synced or synthetic local/echo messages before touching Telegram,
    // checking primary ID, client/wire alias IDs, and content+timestamp fingerprint.
    let db_p = db_path.to_string();
    let msg_key_sets: Vec<(usize, Vec<String>)> = messages
        .iter()
        .enumerate()
        .map(|(i, m)| (i, message_dedup_keys(thread_id, m)))
        .collect();
    let check_sets = msg_key_sets.clone();
    let already_synced_indices: HashSet<usize> = tokio::task::spawn_blocking(move || {
        let mut set = HashSet::new();
        if let Ok(st) = crate::store::MessageStore::open(&db_p) {
            for (i, keys) in check_sets {
                if !keys.is_empty() && st.tg_msg_has_any_key(&keys) {
                    set.insert(i);
                }
            }
        }
        set
    })
    .await
    .unwrap_or_default();

    let mut seen_in_batch: HashSet<String> = HashSet::new();
    let mut pending: Vec<&crate::chat::ChatMessage> = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        if m.id.is_empty()
            || m.id.starts_with("local_")
            || m.id.starts_with("tgzalo-")
            || already_synced_indices.contains(&i)
        {
            continue;
        }
        let keys = &msg_key_sets[i].1;
        if keys.iter().any(|k| seen_in_batch.contains(k)) {
            continue;
        }
        for k in keys {
            seen_in_batch.insert(k.clone());
        }
        pending.push(m);
    }
    if pending.is_empty() {
        return Ok(0);
    }

    let mut topic_id = ensure_topic_for_thread(
        tg,
        db_path,
        &cfg.group_id,
        thread_id,
        thread_name,
        is_group,
        topic_lock,
        cancel,
    )
    .await?;
    let silent = cfg.mute_silent && is_muted;
    let chunk_bytes = cfg.chunk_size_bytes();
    let mut synced_now = 0usize;
    let mut idx = 0usize;

    while idx < pending.len() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }

        // Group adjacent pure-photo messages from the same sender into an album (2..=10).
        let is_album_photo = |m: &crate::chat::ChatMessage| -> bool {
            cfg.sync_media
                && matches!(m.kind, crate::message_model::MessageKind::Photo)
                && !extract_media_candidates(m).is_empty()
        };

        if is_album_photo(pending[idx]) {
            let sender_key = (&pending[idx].sender, pending[idx].is_outgoing);
            let mut end = idx + 1;
            while end < pending.len()
                && (end - idx) < MAX_ALBUM_BATCH_SIZE
                && is_album_photo(pending[end])
                && (&pending[end].sender, pending[end].is_outgoing) == sender_key
            {
                end += 1;
            }
            if end - idx >= 2 {
                let slice = &pending[idx..end];
                let mut downloaded: Vec<(String, String, Vec<u8>)> = Vec::new();
                for m in slice {
                    let cands = extract_media_candidates(m);
                    if let Ok((used_url, bytes)) = download_first_candidate(http, &cands).await {
                        if bytes.len() <= TELEGRAM_DIRECT_MAX_BYTES {
                            let (fname, _) = classify_zalo_media(m, &used_url);
                            downloaded.push((m.id.clone(), fname, bytes));
                        }
                    }
                }
                if downloaded.len() >= 2 {
                    let caption = {
                        let hdr = format_msg_header(slice[0]);
                        let first_txt = slice
                            .iter()
                            .find_map(|m| {
                                let t = m.text.trim();
                                if !t.is_empty() && !t.starts_with("[Hình ảnh") {
                                    Some(t.to_string())
                                } else {
                                    None
                                }
                            })
                            .unwrap_or_default();
                        if first_txt.is_empty() {
                            format!("{hdr}\n🖼 Album ({} ảnh)", downloaded.len())
                        } else {
                            format!("{hdr}\n{first_txt}")
                        }
                    };
                    let pairs: Vec<(String, Vec<u8>)> = downloaded
                        .iter()
                        .map(|(_, f, b)| (f.clone(), b.clone()))
                        .collect();
                    let send_res = retry_tg_call(cancel, || {
                        tg.send_media_group_photos(
                            &cfg.group_id,
                            Some(topic_id),
                            &pairs,
                            &caption,
                            None,
                            silent,
                        )
                    })
                    .await;
                    let send_res = match send_res {
                        Err(e) if is_topic_deleted_err(&e.to_string()) => {
                            topic_id = recreate_deleted_topic(
                                tg,
                                db_path,
                                &cfg.group_id,
                                thread_id,
                                thread_name,
                                is_group,
                                topic_lock,
                                cancel,
                            )
                            .await?;
                            retry_tg_call(cancel, || {
                                tg.send_media_group_photos(
                                    &cfg.group_id,
                                    Some(topic_id),
                                    &pairs,
                                    &caption,
                                    None,
                                    silent,
                                )
                            })
                            .await
                        }
                        other => other,
                    };
                    if let Ok(tg_mids) = send_res {
                        let records: Vec<(String, i64, Vec<String>)> = downloaded
                            .iter()
                            .enumerate()
                            .map(|(i, (zid, _, _))| {
                                let tmid = *tg_mids.get(i).or(tg_mids.first()).unwrap_or(&0);
                                let dkeys = slice
                                    .iter()
                                    .find(|m| m.id == *zid)
                                    .map(|m| message_dedup_keys(thread_id, m))
                                    .unwrap_or_default();
                                (zid.clone(), tmid, dkeys)
                            })
                            .collect();
                        record_synced_pairs(db_path, thread_id, &cfg.group_id, topic_id, records)
                            .await;
                        synced_now += slice.len();
                        on_msg_done(slice.len());
                        idx = end;
                        if idx < pending.len()
                            && !pace_delay.is_zero()
                            && !cancellable_sleep(pace_delay, cancel).await
                        {
                            break;
                        }
                        continue;
                    }
                }
            }
        }

        // Single message send (text or media with fallback + large-file chunking).
        let msg = pending[idx];
        let reply_tg_id = lookup_reply_tg_id(db_path, msg.reply_to_id.as_deref()).await;
        let send_one = send_single_zalo_msg(
            tg,
            http,
            cfg,
            topic_id,
            msg,
            reply_tg_id,
            silent,
            chunk_bytes,
            pace_delay,
            cancel,
        )
        .await;
        let send_one = match send_one {
            Err(e) if is_topic_deleted_err(&e.to_string()) => {
                topic_id = recreate_deleted_topic(
                    tg,
                    db_path,
                    &cfg.group_id,
                    thread_id,
                    thread_name,
                    is_group,
                    topic_lock,
                    cancel,
                )
                .await?;
                send_single_zalo_msg(
                    tg,
                    http,
                    cfg,
                    topic_id,
                    msg,
                    reply_tg_id,
                    silent,
                    chunk_bytes,
                    pace_delay,
                    cancel,
                )
                .await
            }
            other => other,
        };

        if let Ok(tg_mid) = send_one {
            if tg_mid > 0 {
                let dkeys = message_dedup_keys(thread_id, msg);
                record_synced_pairs(
                    db_path,
                    thread_id,
                    &cfg.group_id,
                    topic_id,
                    vec![(msg.id.clone(), tg_mid, dkeys)],
                )
                .await;
                synced_now += 1;
            }
        } else if let Err(e) = send_one {
            eprintln!("[tg-sync] gửi tin {} thất bại: {e}", msg.id);
        }
        on_msg_done(1);
        idx += 1;
        if idx < pending.len()
            && !pace_delay.is_zero()
            && !cancellable_sleep(pace_delay, cancel).await
        {
            break;
        }
    }

    Ok(synced_now)
}

#[allow(clippy::too_many_arguments)]
async fn recreate_deleted_topic(
    tg: &TgClient,
    db_path: &str,
    group_id: &str,
    thread_id: &str,
    thread_name: &str,
    is_group: bool,
    topic_lock: &tokio::sync::Mutex<()>,
    cancel: Option<&AtomicBool>,
) -> Result<i64> {
    let db_p = db_path.to_string();
    let tid_s = thread_id.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut st) = crate::store::MessageStore::open(&db_p) {
            let _ = st.tg_topic_delete(&tid_s);
        }
    })
    .await;
    ensure_topic_for_thread(
        tg,
        db_path,
        group_id,
        thread_id,
        thread_name,
        is_group,
        topic_lock,
        cancel,
    )
    .await
}

async fn lookup_reply_tg_id(db_path: &str, reply_to_id: Option<&str>) -> Option<i64> {
    let rid = reply_to_id?.trim().to_string();
    if rid.is_empty() {
        return None;
    }
    let db_p = db_path.to_string();
    tokio::task::spawn_blocking(move || {
        crate::store::MessageStore::open(&db_p)
            .ok()
            .and_then(|st| st.tg_msg_get_tg_id(&rid))
    })
    .await
    .unwrap_or(None)
}

async fn record_synced_pairs(
    db_path: &str,
    thread_id: &str,
    tg_chat_id: &str,
    tg_topic_id: i64,
    pairs: Vec<(String, i64, Vec<String>)>,
) {
    let db_p = db_path.to_string();
    let tid = thread_id.to_string();
    let cid = tg_chat_id.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut st) = crate::store::MessageStore::open(&db_p) {
            for (zalo_mid, tg_mid, dedup_keys) in pairs {
                let _ = st.tg_msg_put(&zalo_mid, &tid, &cid, tg_topic_id, tg_mid);
                let _ = st.tg_msg_put_dedup_keys(&dedup_keys, tg_mid);
                if tg_mid > 0 {
                    let _ = st.bridge_sent_put(&format!("{cid}:{tg_mid}"), &zalo_mid);
                }
            }
        }
    })
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn send_single_zalo_msg(
    tg: &TgClient,
    http: &reqwest::Client,
    cfg: &TgSyncConfig,
    topic_id: i64,
    msg: &crate::chat::ChatMessage,
    reply_tg_id: Option<i64>,
    silent: bool,
    chunk_bytes: usize,
    chunk_delay: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<i64> {
    let header = format_msg_header(msg);
    let media_candidates = if cfg.sync_media {
        extract_media_candidates(msg)
    } else {
        Vec::new()
    };

    let should_upload_media = !media_candidates.is_empty()
        && matches!(
            msg.kind,
            crate::message_model::MessageKind::Photo
                | crate::message_model::MessageKind::Video
                | crate::message_model::MessageKind::Voice
                | crate::message_model::MessageKind::File
        );

    if should_upload_media {
        if let Ok((used_url, bytes)) = download_first_candidate(http, &media_candidates).await {
            let (fname, kind) = classify_zalo_media(msg, &used_url);
            let txt = msg.text.trim();
            let caption = if txt.is_empty()
                || txt.starts_with("[Hình ảnh")
                || txt.starts_with("[Video")
                || txt.starts_with("[Tệp")
            {
                format!("{header}\n{fname}")
            } else {
                format!("{header}\n{txt}")
            };
            return send_media_or_chunked(
                tg,
                &cfg.group_id,
                topic_id,
                &fname,
                &bytes,
                &caption,
                kind,
                reply_tg_id,
                silent,
                chunk_bytes,
                chunk_delay.max(Duration::from_millis(1200)),
                cancel,
            )
            .await;
        }
    }

    let mut body = if msg.text.trim().is_empty() {
        match msg.kind {
            crate::message_model::MessageKind::Photo => "[Hình ảnh]".to_string(),
            crate::message_model::MessageKind::Video => "[Video]".to_string(),
            crate::message_model::MessageKind::Voice => "[Tin nhắn thoại]".to_string(),
            crate::message_model::MessageKind::Sticker => "[Nhãn dán]".to_string(),
            crate::message_model::MessageKind::File => "[Tệp đính kèm]".to_string(),
            _ => "(tin nhắn trống)".to_string(),
        }
    } else {
        msg.text.clone()
    };
    if let Some(ref u) = msg.link_url.as_ref().filter(|u| !u.trim().is_empty()) {
        if !body.contains(u.as_str()) {
            body.push('\n');
            body.push_str(u);
        }
    }
    let full = format!("{header}\n{body}");
    retry_tg_call(cancel, || {
        tg.send_text_opts(&cfg.group_id, Some(topic_id), &full, reply_tg_id, silent)
    })
    .await
}

/// Handle one batch of Telegram `getUpdates` for 2-way sync (Telegram Topic -> Zalo).
///
/// Returns the updated `tg_offset` plus optional toast notifications for the GUI.
#[allow(clippy::too_many_arguments)]
pub async fn process_telegram_updates(
    tg: &TgClient,
    cfg: &TgSyncConfig,
    session: &Arc<tokio::sync::Mutex<crate::session::Session>>,
    db_path: &str,
    data_dir: &Path,
    updates: Vec<TgUpdate>,
    mut tg_offset: i64,
) -> (i64, Vec<String>) {
    let mut notices = Vec::new();
    let expected_chat_id = cfg.group_id.trim();

    for u in updates {
        tg_offset = tg_offset.max(u.update_id + 1);
        let Some(msg) = u.message else { continue };
        let chat_str = msg.chat.id.to_string();
        if !expected_chat_id.is_empty() && chat_str != expected_chat_id {
            continue;
        }
        if msg.from.as_ref().is_some_and(|f| f.is_bot) {
            continue;
        }
        if cfg.owner_id != 0 && msg.from.as_ref().map(|f| f.id).unwrap_or(0) != cfg.owner_id {
            continue;
        }

        let tg_key = format!("{}:{}", msg.chat.id, msg.message_id);
        let db_p = db_path.to_string();
        let key_c = tg_key.clone();
        let already = tokio::task::spawn_blocking(move || {
            crate::store::MessageStore::open(&db_p)
                .ok()
                .is_some_and(|st| {
                    st.bridge_sent_has(&key_c)
                        || st
                            .thread_kv_get("__bridge", &format!("tgseen-{key_c}"))
                            .is_some()
                })
        })
        .await
        .unwrap_or(false);
        if already {
            continue;
        }

        let topic_id = msg.effective_topic_id();

        // Built-in `/status` diagnostic command inside the Telegram supergroup.
        if msg.text.trim().starts_with("/status") {
            let db_p2 = db_path.to_string();
            let (topics, synced) = tokio::task::spawn_blocking(move || {
                crate::store::MessageStore::open(&db_p2)
                    .ok()
                    .map(|st| (st.tg_topic_list().len(), st.tg_msg_count()))
                    .unwrap_or((0, 0))
            })
            .await
            .unwrap_or((0, 0));
            let mode = if cfg.two_way {
                "2 chiều (Zalo ↔ Telegram)"
            } else {
                "1 chiều (Zalo → Telegram)"
            };
            let reply = format!(
                "⚡ ZBolt Telegram Sync\n• Chế độ: {mode}\n• Topic đã liên kết: {topics}\n• Tin nhắn đã đồng bộ: {synced}\n• Hội thoại loại trừ: {}",
                cfg.excluded_threads.len()
            );
            let _ = tg
                .send_text_opts(&chat_str, topic_id, &reply, Some(msg.message_id), true)
                .await;
            mark_tg_seen(db_path, &tg_key, tg_offset).await;
            continue;
        }

        if !cfg.two_way {
            mark_tg_seen(db_path, &tg_key, tg_offset).await;
            continue;
        }

        let Some(tid_num) = topic_id else {
            mark_tg_seen(db_path, &tg_key, tg_offset).await;
            continue;
        };

        let db_p3 = db_path.to_string();
        let chat_c = chat_str.clone();
        let mapping = tokio::task::spawn_blocking(move || {
            crate::store::MessageStore::open(&db_p3)
                .ok()
                .and_then(|st| st.tg_topic_find_by_tg(&chat_c, tid_num))
        })
        .await
        .unwrap_or(None);

        let Some(mapping) = mapping else {
            mark_tg_seen(db_path, &tg_key, tg_offset).await;
            continue;
        };
        if cfg.is_excluded(&mapping.thread_id) {
            mark_tg_seen(db_path, &tg_key, tg_offset).await;
            continue;
        }

        let body = if !msg.text.trim().is_empty() {
            msg.text.trim().to_string()
        } else {
            msg.caption.trim().to_string()
        };

        let sess_snapshot = { session.lock().await.clone() };
        let mut sent_ok = false;

        if cfg.sync_media {
            if let Some((file_id, fname)) = msg.primary_attachment() {
                if let Ok((dl_name, bytes)) = tg.download_tg_file(&file_id).await {
                    let chosen_name = if fname.ends_with(".bin") && !dl_name.is_empty() {
                        dl_name
                    } else {
                        fname
                    };
                    let dir = bridge_dir(data_dir, &mapping.thread_id);
                    let _ = std::fs::create_dir_all(&dir);
                    let dest = dir.join(format!(
                        "tg_{}_{}",
                        msg.message_id,
                        sanitize_filename(&chosen_name, "file.bin")
                    ));
                    if std::fs::write(&dest, &bytes).is_ok() {
                        match crate::chat::send_attachment(
                            &sess_snapshot,
                            &mapping.thread_id,
                            mapping.is_group,
                            &dest,
                            &body,
                        )
                        .await
                        {
                            Ok((_, sent_msg)) => {
                                sent_ok = true;
                                if !sent_msg.id.is_empty() {
                                    let dkeys = message_dedup_keys(&mapping.thread_id, &sent_msg);
                                    record_synced_pairs(
                                        db_path,
                                        &mapping.thread_id,
                                        &chat_str,
                                        tid_num,
                                        vec![(sent_msg.id, msg.message_id, dkeys)],
                                    )
                                    .await;
                                }
                                notices.push(format!(
                                    "📨 Đã gửi file từ Telegram → {}",
                                    mapping.thread_name
                                ));
                            }
                            Err(e) => {
                                eprintln!("[tg-sync] TG->Zalo gửi file lỗi: {e}");
                            }
                        }
                        let _ = std::fs::remove_file(&dest);
                    }
                }
            }
        }

        if !sent_ok && !body.is_empty() {
            let res = if mapping.is_group {
                crate::chat::send_group_message(&sess_snapshot, &mapping.thread_id, &body).await
            } else {
                crate::chat::send_message(&sess_snapshot, &mapping.thread_id, &body).await
            };
            match res {
                Ok(resp) => {
                    let zalo_mid = resp
                        .pointer("/data/msgId")
                        .or_else(|| resp.get("msgId"))
                        .and_then(|v| {
                            v.as_str()
                                .map(str::to_string)
                                .or_else(|| v.as_i64().map(|n| n.to_string()))
                        })
                        .unwrap_or_default();
                    if !zalo_mid.is_empty() {
                        let dkeys = vec![zalo_mid.clone()];
                        record_synced_pairs(
                            db_path,
                            &mapping.thread_id,
                            &chat_str,
                            tid_num,
                            vec![(zalo_mid, msg.message_id, dkeys)],
                        )
                        .await;
                    }
                    notices.push(format!("📨 Telegram → {}", mapping.thread_name));
                }
                Err(e) => {
                    eprintln!("[tg-sync] TG->Zalo gửi tin lỗi: {e}");
                }
            }
        }

        mark_tg_seen(db_path, &tg_key, tg_offset).await;
    }

    (tg_offset, notices)
}

async fn mark_tg_seen(db_path: &str, tg_key: &str, tg_offset: i64) {
    let db_p = db_path.to_string();
    let key = format!("tgseen-{tg_key}");
    let off_s = tg_offset.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut st) = crate::store::MessageStore::open(&db_p) {
            let _ = st.thread_kv_set("__bridge", &key, "1");
            let _ = st.thread_kv_set("__bridge", "tg_offset", &off_s);
        }
    })
    .await;
}

/// Bridge runtime: poll Zalo + Telegram long-poll for CLI `--tg-bridge`.
pub async fn run_bridge_loop(
    session: crate::session::Session,
    db_path: String,
    data_dir: PathBuf,
    quota_bytes: u64,
    topic_map: TopicMap,
    owner_id: i64,
    dry_run: bool,
) -> Result<()> {
    run_bridge_loop_inner(
        session,
        db_path,
        data_dir,
        quota_bytes,
        topic_map,
        owner_id,
        dry_run,
        false,
    )
    .await
}

/// Full CLI bridge loop with explicit media switch.
#[allow(clippy::too_many_arguments)]
pub async fn run_bridge_loop_full(
    session: crate::session::Session,
    db_path: String,
    data_dir: PathBuf,
    quota_bytes: u64,
    topic_map: TopicMap,
    owner_id: i64,
    dry_run: bool,
    media: bool,
) -> Result<()> {
    run_bridge_loop_inner(
        session,
        db_path,
        data_dir,
        quota_bytes,
        topic_map,
        owner_id,
        dry_run,
        media,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_bridge_loop_inner(
    session: crate::session::Session,
    db_path: String,
    data_dir: PathBuf,
    quota_bytes: u64,
    topic_map: TopicMap,
    owner_id: i64,
    dry_run: bool,
    media: bool,
) -> Result<()> {
    let token = std::env::var("TELEGRAM_BOT_TOKEN").unwrap_or_default();
    if token.trim().is_empty() && !dry_run {
        anyhow::bail!("thiếu TELEGRAM_BOT_TOKEN (hoặc chạy --dry-run để test không gửi)");
    }
    let tg = if dry_run && token.trim().is_empty() {
        TgClient {
            base: "https://api.telegram.org".into(),
            token: String::new(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(45))
                .build()?,
            upload_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(180))
                .build()?,
        }
    } else {
        TgClient::new(&token)?
    };
    let mut threads = crate::chat::load_threads_cache();
    crate::store::load_history_into_threads(&db_path, &mut threads, 50);
    let mut state = crate::chat::PollState::default();
    let mut seen: HashSet<String> = HashSet::new();
    for th in &threads {
        for m in &th.messages {
            seen.insert(m.id.clone());
        }
    }
    let mut tg_offset: i64 = 0;
    if let Ok(st) = crate::store::MessageStore::open(&db_path) {
        if let Some(v) = st.thread_kv_get("__bridge", "tg_offset") {
            tg_offset = v.parse::<i64>().unwrap_or(0);
        }
    }
    println!(
        "[bridge] start: {} pairs, quota {}MB{}",
        topic_map.len(),
        quota_bytes / 1024 / 1024,
        if dry_run { " [dry-run]" } else { "" }
    );
    let mut topic_map = topic_map;
    {
        let guesses: Vec<(String, String)> = topic_map
            .iter()
            .filter(|(k, _)| !k.contains('/'))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (chat, ztid) in guesses {
            let tname = threads
                .iter()
                .find(|t| t.id == ztid)
                .map(|t| t.name.clone())
                .unwrap_or_else(|| ztid.clone());
            if dry_run {
                println!("[bridge dry] would ensure topic in {chat} for '{tname}'");
                continue;
            }
            if !tg.is_forum(&chat).await {
                eprintln!("[bridge] chat {chat} không phải Forum Supergroup — hãy bật Topics trong cài đặt nhóm.");
                continue;
            }
            let short: String = tname.chars().take(100).collect();
            match tg.create_topic(&chat, &short).await {
                Ok(tid) => {
                    println!("[bridge] created topic {tid} in {chat} for '{tname}'");
                    topic_map.remove(&chat);
                    topic_map.insert(format!("{chat}/{tid}"), ztid);
                }
                Err(e) => eprintln!("[bridge] create topic FAIL {chat}: {e}"),
            }
        }
    }
    // Build reverse lookup AFTER topic auto-creation so newly created topics are included.
    let mut rev: HashMap<String, String> = HashMap::new();
    for (tg_key, zt) in &topic_map {
        rev.insert(zt.clone(), tg_key.clone());
    }
    loop {
        let mut st = state.clone();
        let mut th = threads.clone();
        if crate::chat::poll_new_messages(&session, &mut st, &mut th)
            .await
            .is_ok()
        {
            state = st;
            let before: HashSet<String> = threads
                .iter()
                .flat_map(|t| t.messages.iter().map(|m| m.id.clone()))
                .collect();
            threads = th;
            let mut batch: Vec<(String, String, Vec<TgJob>)> = Vec::new();
            for t in threads.clone() {
                let Some(target) = rev.get(&t.id) else {
                    continue;
                };
                for m in t.messages.iter().filter(|m| {
                    !before.contains(&m.id)
                        && !m.id.starts_with("local_")
                        && !m.id.starts_with("tgzalo-")
                }) {
                    seen.insert(m.id.clone());
                    if dry_run {
                        println!(
                            "[bridge dry] Z->TG {} :: {}: {}",
                            t.name,
                            m.sender,
                            m.text.chars().take(60).collect::<String>()
                        );
                        continue;
                    }
                    if let Ok(mut store) = crate::store::MessageStore::open(&db_path) {
                        match forward_zalo_to_tg(
                            &mut store,
                            &data_dir,
                            quota_bytes,
                            target,
                            &t,
                            m,
                            media,
                        )
                        .await
                        {
                            Ok(jobs) => {
                                if !jobs.is_empty() {
                                    batch.push((t.id.clone(), m.id.clone(), jobs));
                                }
                            }
                            Err(e) => eprintln!("[bridge] Z->TG build {} FAIL: {e}", m.id),
                        }
                    }
                }
            }
            if !batch.is_empty() {
                let all: Vec<TgJob> = batch.iter().flat_map(|(_, _, js)| js.clone()).collect();
                if dry_run {
                    println!("[bridge dry] flush {} jobs (skipped)", all.len());
                } else {
                    let mids = flush_queue(&tg, all, false).await;
                    if let Ok(mut store) = crate::store::MessageStore::open(&db_path) {
                        let mut k = 0usize;
                        for (tid, mid0, jobs) in &batch {
                            let (chat, _topic) =
                                split_tg_target(rev.get(tid).map(String::as_str).unwrap_or(""));
                            for _ in jobs {
                                if k < mids.len() && mids[k] > 0 {
                                    let _ =
                                        store.bridge_sent_put(&format!("{chat}:{}", mids[k]), mid0);
                                    println!("[bridge] Z->TG {mid0} mid={}", mids[k]);
                                }
                                k += 1;
                            }
                        }
                    }
                }
            }
            crate::chat::save_threads_cache(&threads);
        }

        match tg.get_updates(tg_offset, 25).await {
            Ok(updates) => {
                for u in updates {
                    tg_offset = tg_offset.max(u.update_id + 1);
                    let Some(msg) = u.message else { continue };
                    if msg.from.as_ref().is_some_and(|f| f.is_bot) {
                        continue;
                    }
                    if owner_id != 0
                        && msg.from.as_ref().map(|f| f.id).unwrap_or(0) != owner_id
                    {
                        continue;
                    }
                    let key = format!("{}:{}", msg.chat.id, msg.message_id);
                    let already = crate::store::MessageStore::open(&db_path)
                        .ok()
                        .and_then(|st| st.thread_kv_get("__bridge", &format!("tgseen-{key}")))
                        .is_some();
                    if already {
                        continue;
                    }
                    let full = match msg.effective_topic_id() {
                        Some(tp) => format!("{}/{}", msg.chat.id, tp),
                        None => msg.chat.id.to_string(),
                    };
                    let ztid = topic_map
                        .get(&full)
                        .or_else(|| topic_map.get(&msg.chat.id.to_string()));
                    let Some(ztid) = ztid else { continue };
                    let body = if !msg.text.trim().is_empty() {
                        msg.text.clone()
                    } else if !msg.caption.trim().is_empty() {
                        msg.caption.clone()
                    } else {
                        String::new()
                    };
                    let mut sent_ok = false;
                    if media && !dry_run {
                        if let Some((fid, fname)) = msg.primary_attachment() {
                            if let Ok((_, bytes)) = tg.download_tg_file(&fid).await {
                                if let Ok(mut store) = crate::store::MessageStore::open(&db_path) {
                                    let dir = bridge_dir(&data_dir, ztid);
                                    let _ = std::fs::create_dir_all(&dir);
                                    let dest = dir.join(format!("tg_{}_{fname}", msg.message_id));
                                    match ensure_quota(&mut store, quota_bytes, bytes.len() as u64)
                                    {
                                        Ok(()) => {
                                            if std::fs::write(&dest, &bytes).is_ok() {
                                                let th = threads.iter().find(|t| &t.id == ztid);
                                                let is_group =
                                                    th.map(|t| t.is_group).unwrap_or(false);
                                                match crate::chat::send_attachment(
                                                    &session, ztid, is_group, &dest, &body,
                                                )
                                                .await
                                                {
                                                    Ok(_) => {
                                                        println!(
                                                            "[bridge] TG->Z file {} ok",
                                                            msg.message_id
                                                        );
                                                        sent_ok = true;
                                                    }
                                                    Err(e) => {
                                                        eprintln!("[bridge] TG->Z file FAIL: {e}")
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => eprintln!("[bridge] quota refuse: {e}"),
                                    }
                                }
                            }
                        }
                    }
                    if !sent_ok && !body.trim().is_empty() && !dry_run {
                        let th = threads.iter().find(|t| &t.id == ztid);
                        let is_group = th.map(|t| t.is_group).unwrap_or(false);
                        let res = if is_group {
                            crate::chat::send_group_message(&session, ztid, &body).await
                        } else {
                            crate::chat::send_message(&session, ztid, &body).await
                        };
                        match res {
                            Ok(_) => println!("[bridge] TG->Z text {} ok", msg.message_id),
                            Err(e) => eprintln!("[bridge] TG->Z text FAIL: {e}"),
                        }
                    }
                    if dry_run {
                        println!(
                            "[bridge dry] TG->Z chat={} topic={:?} :: {}",
                            msg.chat.id,
                            msg.effective_topic_id(),
                            body.chars().take(80).collect::<String>()
                        );
                    }
                    if let Ok(mut store) = crate::store::MessageStore::open(&db_path) {
                        let _ = store.thread_kv_set("__bridge", &format!("tgseen-{key}"), "1");
                        let _ = store.thread_kv_set("__bridge", "tg_offset", &tg_offset.to_string());
                    }
                }
            }
            Err(e) => eprintln!("[bridge] tg poll: {e}"),
        }
        if dry_run {
            eprintln!("[bridge dry] tick ok (tg poll attempted, no sends)");
        }
    }
}

/// Build outbound job(s) for one Zalo message for CLI `--tg-bridge`.
#[allow(clippy::too_many_arguments)]
pub async fn forward_zalo_to_tg(
    store: &mut crate::store::MessageStore,
    data_dir: &Path,
    quota_bytes: u64,
    tg_target: &str,
    thread: &crate::chat::Thread,
    msg: &crate::chat::ChatMessage,
    media: bool,
) -> Result<Vec<TgJob>> {
    let (chat, topic) = split_tg_target(tg_target);
    let caption = format!("{} · {}", msg.sender, msg.time);
    let url = msg.link_url.clone().filter(|u| !u.is_empty());
    if url.is_none() || !media {
        let mut text = if msg.text.trim().is_empty() {
            "(tin nhắn rỗng)".to_string()
        } else {
            msg.text.clone()
        };
        if url.is_some() && !media {
            text.push_str("\n[đính kèm: bật --media để tải tệp]");
        }
        return Ok(vec![TgJob::Text {
            chat,
            thread: topic,
            text: format!("{caption}\n{text}"),
            reply_to: None,
        }]);
    }
    let url = url.unwrap();
    let dir = bridge_dir(data_dir, &thread.id);
    std::fs::create_dir_all(&dir)?;
    let fname = url
        .split(['?', '#'])
        .next()
        .unwrap_or("file.bin")
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("file.bin")
        .to_string();
    let dest = dir.join(format!("{}_{fname}", msg.id.replace('/', "_")));
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(120))
        .build()?;
    let bytes = client.get(&url).send().await?.bytes().await?.to_vec();
    ensure_quota(store, quota_bytes, bytes.len() as u64)?;
    std::fs::write(&dest, &bytes)?;
    let is_photo = matches!(msg.kind, crate::message_model::MessageKind::Photo)
        || dest
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                matches!(
                    e.to_ascii_lowercase().as_str(),
                    "png" | "jpg" | "jpeg" | "gif" | "webp"
                )
            })
            .unwrap_or(false);
    let label: String = if msg.text.trim().is_empty() {
        fname.clone()
    } else {
        msg.text.chars().take(120).collect()
    };
    let caption2 = format!("{caption}\n{label}");
    store.bridge_file_put(&BridgeFile {
        msg_id: format!("tgzalo-{}", msg.id),
        thread_id: thread.id.clone(),
        path: dest.to_string_lossy().to_string(),
        tg_file_id: String::new(),
        zalo_url: url,
        bytes: bytes.len() as u64,
        offset: bytes.len() as u64,
        done: true,
        last_access: crate::login::unix_now(),
    })?;
    Ok(vec![TgJob::File {
        chat,
        thread: topic,
        path: dest.to_string_lossy().to_string(),
        caption: caption2,
        is_photo,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_map_parses_pairs() {
        let m = parse_topic_map("  1/2 : tid1 , 3:tid2,bad, :x ");
        assert_eq!(m.get("1/2").map(String::as_str), Some("tid1"));
        assert_eq!(m.get("3").map(String::as_str), Some("tid2"));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn quota_lru_evicts_oldest_first() {
        let dir = std::env::temp_dir().join(format!("zlite-bridge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dbp = dir.join("t.db");
        let mut st = crate::store::MessageStore::open(dbp.to_str().unwrap()).unwrap();
        let mk = |id: &str, bytes: u64, last: i64| BridgeFile {
            msg_id: id.into(),
            thread_id: "t1".into(),
            path: dir.join(id).to_string_lossy().to_string(),
            tg_file_id: String::new(),
            zalo_url: String::new(),
            bytes,
            offset: bytes,
            done: true,
            last_access: last,
        };
        std::fs::write(dir.join("a"), vec![0u8; 500]).unwrap();
        std::fs::write(dir.join("b"), vec![0u8; 300]).unwrap();
        st.bridge_file_put(&mk("a", 500, 1)).unwrap();
        st.bridge_file_put(&mk("b", 300, 2)).unwrap();
        ensure_quota(&mut st, 1000, 300).unwrap();
        let rest = st.bridge_files_all().unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].msg_id, "b");
        assert!(ensure_quota(&mut st, 100, 500).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_target_chat_and_topic() {
        assert_eq!(split_tg_target("-100x"), ("-100x".into(), None));
        assert_eq!(split_tg_target("-100x/5"), ("-100x".to_string(), Some(5)));
    }

    #[test]
    fn bridge_dir_sanitizes_thread() {
        let p = bridge_dir(Path::new("/d"), "g12 3/4:b");
        assert_eq!(p, PathBuf::from("/d/bridge/g12_3_4_b"));
    }

    #[test]
    fn large_file_chunking_reassembles_losslessly_with_matching_sha256() {
        let payload: Vec<u8> = (0..10_050).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let expected_sha = sha256_hex(&payload);
        let chunks = split_bytes_into_chunks("clip:2026/01.mp4", &payload, 4096);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].0, "clip_2026_01.mp4.part001");
        assert_eq!(chunks[1].0, "clip_2026_01.mp4.part002");
        assert_eq!(chunks[2].0, "clip_2026_01.mp4.part003");
        let mut joined = Vec::new();
        for (_, slice) in chunks {
            joined.extend_from_slice(slice);
        }
        assert_eq!(joined, payload);
        assert_eq!(sha256_hex(&joined), expected_sha);
    }

    #[test]
    fn parse_retry_after_handles_json_and_text_errors() {
        let json_err = r#"{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 19","parameters":{"retry_after":19}}"#;
        assert_eq!(parse_retry_after(json_err), Some(19));
        assert_eq!(
            parse_retry_after("telegram sendMessage error 429 (retry_after=12): Too Many Requests"),
            Some(12)
        );
        assert_eq!(parse_retry_after("telegram sendMessage error 400: bad request"), None);
    }

    #[test]
    fn tg_message_reads_top_level_message_thread_id() {
        let raw = r#"{
            "update_id": 100,
            "message": {
                "message_id": 55,
                "message_thread_id": 4201,
                "chat": {"id": -1001234567890},
                "from": {"id": 999, "is_bot": false, "first_name": "Hung"},
                "text": "xin chao"
            }
        }"#;
        let u: TgUpdate = serde_json::from_str(raw).unwrap();
        let m = u.message.unwrap();
        assert_eq!(m.effective_topic_id(), Some(4201));
        assert_eq!(m.chat.id, -1001234567890);
        assert_eq!(m.text, "xin chao");
    }

    #[test]
    fn tg_sync_config_redacts_token_and_tracks_exclusions() {
        let mut cfg = TgSyncConfig {
            bot_token: "123456:SECRET_TOKEN_ABC".into(),
            group_id: "-100999".into(),
            ..Default::default()
        };
        cfg.excluded_threads.insert("grp_1".into());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SECRET_TOKEN_ABC"));
        assert!(dbg.contains("<redacted>"));
        assert!(cfg.is_excluded("grp_1"));
        assert!(!cfg.is_excluded("grp_2"));
    }

    #[test]
    fn sqlite_tg_topic_and_msg_maps_roundtrip() {
        let mut st = crate::store::MessageStore::open(":memory:").unwrap();
        let m = TgTopicMapping {
            thread_id: "g_100".into(),
            tg_chat_id: "-100555".into(),
            tg_topic_id: 77,
            thread_name: "👥 Nhóm Test".into(),
            is_group: true,
            updated_at: 1_700_000_000,
        };
        st.tg_topic_upsert(&m).unwrap();
        assert_eq!(st.tg_topic_get("g_100"), Some(m.clone()));
        assert_eq!(st.tg_topic_find_by_tg("-100555", 77), Some(m));

        assert!(!st.tg_msg_has_zalo("z_msg_1"));
        st.tg_msg_put("z_msg_1", "g_100", "-100555", 77, 888).unwrap();
        assert!(st.tg_msg_has_zalo("z_msg_1"));
        assert_eq!(st.tg_msg_get_tg_id("z_msg_1"), Some(888));
        assert_eq!(
            st.tg_msg_get_zalo_id("-100555", 888).as_deref(),
            Some("z_msg_1")
        );
        assert_eq!(st.tg_msg_count(), 1);
    }

    #[test]
    fn tg_dedup_matches_reconciled_client_wire_ids_and_content_fingerprint() {
        let mut st = crate::store::MessageStore::open(":memory:").unwrap();
        let sent_local = crate::chat::ChatMessage {
            id: "out_1733000111".into(),
            client_message_id: "1733000111".into(),
            sender: "Tôi".into(),
            text: "Xin chào anh".into(),
            is_outgoing: true,
            ts: 1_733_000_111_250,
            ..Default::default()
        };
        let keys_sent = message_dedup_keys("u_42", &sent_local);
        st.tg_msg_put(&sent_local.id, "u_42", "-100555", 77, 901).unwrap();
        st.tg_msg_put_dedup_keys(&keys_sent, 901).unwrap();
        // Adding dedup aliases must NOT inflate tg_msg_count().
        assert_eq!(st.tg_msg_count(), 1);

        // Same message hydrated later with a server msgId after a version upgrade:
        let mut reconciled = crate::chat::ChatMessage {
            id: "5889900112233".into(),
            client_message_id: "1733000111".into(),
            sender: "Tôi".into(),
            text: "Xin chào anh".into(),
            is_outgoing: true,
            ts: 1_733_000_111_250,
            ..Default::default()
        };
        reconciled.wire_ref.server_id = Some(serde_json::json!("5889900112233"));
        assert!(st.tg_msg_has_any_key(&message_dedup_keys("u_42", &reconciled)));

        // Even if ALL IDs differ (e.g. backup import or ID format change), content+ts fingerprint matches:
        let reimported = crate::chat::ChatMessage {
            id: "legacy_999".into(),
            client_message_id: String::new(),
            sender: "Minh".into(),
            text: "Xin chào anh".into(),
            is_outgoing: true,
            ts: 1_733_000_111, // seconds instead of ms!
            ..Default::default()
        };
        assert!(st.tg_msg_has_any_key(&message_dedup_keys("u_42", &reimported)));

        // Distinct message is NOT falsely deduplicated:
        let other = crate::chat::ChatMessage {
            id: "5889900999999".into(),
            client_message_id: "1733000222".into(),
            sender: "Tôi".into(),
            text: "Tin nhắn mới hoàn toàn".into(),
            is_outgoing: true,
            ts: 1_733_000_222_000,
            ..Default::default()
        };
        assert!(!st.tg_msg_has_any_key(&message_dedup_keys("u_42", &other)));
    }
}
