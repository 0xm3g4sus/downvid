use crate::session::{self, Session};
use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use url::Url;

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn normalize_base_url(value: &str) -> Result<String> {
    let trimmed = value.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).context("Invalid Downvid URL")?;
    if url.query().is_some() || url.fragment().is_some() {
        bail!("The Downvid URL must not contain a query or fragment.");
    }
    let host = url.host_str().unwrap_or("");
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        bail!("Downvid requires HTTPS (http is only allowed for localhost).");
    }
    Ok(trimmed.to_string())
}

pub fn error_message(status: StatusCode, body: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let from_body = parsed
        .as_ref()
        .and_then(|value| value.get("error"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned);

    let retry_after = parsed
        .as_ref()
        .and_then(|value| value.get("retryAfter").or_else(|| value.get("retry_after")))
        .and_then(Value::as_i64);

    let message = from_body.unwrap_or_else(|| match status.as_u16() {
        400 => "Downvid rejected the request.".to_string(),
        401 => "Your session is not valid. Run `downvid login` again.".to_string(),
        403 => "Downvid blocked this request.".to_string(),
        404 => "Downvid could not find that item.".to_string(),
        413 => "That request is too large.".to_string(),
        429 => "Too many requests. Please slow down.".to_string(),
        503 => "Downvid is busy right now. Please try again shortly.".to_string(),
        504 => "Downvid timed out. Please try again.".to_string(),
        other => format!("Downvid returned HTTP {other}."),
    });

    match retry_after {
        Some(seconds) if seconds > 0 && status == StatusCode::TOO_MANY_REQUESTS => {
            format!("{message} Try again in {seconds}s.")
        }
        _ => message,
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
    device_id: String,
}

#[derive(Debug, Clone)]
pub struct MusicOption {
    pub id: String,
    pub label: String,
}

pub struct MusicSearch {
    pub session_id: String,
    pub options: Vec<MusicOption>,
}

pub struct Downloaded {
    pub path: PathBuf,
    pub bytes: u64,
}

pub struct Api {
    base: String,
    http: Client,
    session: Session,
    timeout: Duration,
}

impl Api {
    pub fn new(raw_base_url: &str, timeout_secs: u64) -> Result<Self> {
        let base = normalize_base_url(raw_base_url)?;
        let session = session::load()?.context("Not signed in. Run `downvid login` first.")?;

        if session.base_url.trim_end_matches('/') != base {
            bail!(
                "You are signed in to {}, not {}. Run `downvid logout` and sign in again.",
                session.base_url,
                base
            );
        }

        let http = Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .user_agent(concat!("downvid-cli/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("Could not create the HTTP client")?;

        Ok(Self {
            base,
            http,
            session,
            timeout: Duration::from_secs(timeout_secs.max(5)),
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub async fn refresh(&mut self) -> Result<()> {
        let res = self
            .http
            .post(format!("{}/api/cli/refresh", self.base))
            .timeout(self.timeout)
            .json(&json!({ "refresh_token": self.session.refresh_token }))
            .send()
            .await
            .context("Could not reach Downvid")?;

        let status = res.status();
        let text = res.text().await.unwrap_or_default();

        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST) {
            bail!("Your session expired. Run `downvid login` again.");
        }
        if !status.is_success() {
            bail!("{}", error_message(status, &text));
        }

        let token: TokenResponse =
            serde_json::from_str(&text).context("Unexpected response from Downvid")?;
        self.session.access_token = token.access_token;
        self.session.access_expires_at = now_epoch() + token.expires_in;
        self.session.refresh_token = token.refresh_token;
        self.session.device_id = token.device_id;
        session::save(&self.session)?;
        Ok(())
    }

    pub async fn whoami(&mut self) -> Result<(String, i64)> {
        self.refresh().await?;
        let remaining = (self.session.access_expires_at - now_epoch()).max(0);
        Ok((self.session.device_id.clone(), remaining))
    }

    async fn ensure_access(&mut self) -> Result<()> {
        if now_epoch() + 30 >= self.session.access_expires_at {
            self.refresh().await?;
        }
        Ok(())
    }

    async fn send_json(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
        with_client_id: bool,
    ) -> Result<Value> {
        self.ensure_access().await?;

        for attempt in 0..2 {
            let mut request = self
                .http
                .request(method.clone(), format!("{}{}", self.base, path))
                .timeout(self.timeout)
                .bearer_auth(&self.session.access_token);

            if with_client_id {
                request = request.header("x-client-id", &self.session.client_id);
            }
            if let Some(body) = &body {
                request = request.json(body);
            }

            let res = request.send().await.context("Could not reach Downvid")?;
            let status = res.status();
            let retry_header = res
                .headers()
                .get("retry-after")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<i64>().ok());
            let text = res.text().await.unwrap_or_default();

            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.refresh().await?;
                continue;
            }

            if !status.is_success() {
                let mut message = error_message(status, &text);
                if status == StatusCode::TOO_MANY_REQUESTS && !message.contains("Try again in") {
                    if let Some(seconds) = retry_header {
                        message = format!("{message} Try again in {seconds}s.");
                    }
                }
                bail!("{message}");
            }

            return serde_json::from_str(&text)
                .with_context(|| format!("Unexpected response from Downvid for {path}"));
        }

        bail!("Could not authenticate the request. Run `downvid login` again.");
    }

    pub async fn start_download(&mut self, url: &str) -> Result<String> {
        let trimmed = url.trim();
        let parsed = Url::parse(trimmed).context("That does not look like a valid link")?;
        if !matches!(parsed.scheme(), "http" | "https") {
            bail!("Only http and https links are supported.");
        }
        if trimmed.len() > 2048 {
            bail!("That link is too long.");
        }

        let data = self
            .send_json(
                Method::POST,
                "/api/cli/download",
                Some(json!({ "url": trimmed })),
                false,
            )
            .await?;

        data.get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("Downvid did not return a download id")
    }

    pub async fn search_music(&mut self, query: &str) -> Result<MusicSearch> {
        let data = self
            .send_json(
                Method::POST,
                "/api/cli/music/search",
                Some(json!({ "query": query })),
                true,
            )
            .await?;

        let session_id = data
            .get("sessionId")
            .and_then(Value::as_str)
            .context("Downvid did not return a music session")?
            .to_string();

        let mut options = Vec::new();
        if let Some(suggestions) = data.get("suggestions").and_then(Value::as_array) {
            for item in suggestions {
                if let (Some(id), Some(label)) = (
                    item.get("id").and_then(Value::as_str),
                    item.get("label").and_then(Value::as_str),
                ) {
                    options.push(MusicOption {
                        id: id.to_string(),
                        label: label.to_string(),
                    });
                }
            }
        }

        Ok(MusicSearch {
            session_id,
            options,
        })
    }

    pub async fn start_music_download(
        &mut self,
        session_id: &str,
        option_id: &str,
    ) -> Result<String> {
        let data = self
            .send_json(
                Method::POST,
                "/api/cli/music/download",
                Some(json!({ "sessionId": session_id, "optionId": option_id })),
                true,
            )
            .await?;

        data.get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("Downvid did not return a download id")
    }

    pub async fn wait_until_ready<F: FnMut(i64)>(
        &mut self,
        id: &str,
        mut on_progress: F,
    ) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10 * 60);

        loop {
            let data = self
                .send_json(Method::GET, &format!("/api/cli/progress/{id}"), None, false)
                .await?;

            let progress = data.get("progress").and_then(Value::as_i64).unwrap_or(-1);
            if progress < 0 {
                let message = data
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("This media could not be downloaded.");
                bail!("{message}");
            }

            on_progress(progress);
            if progress >= 100 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("Timed out waiting for Downvid to finish the download.");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub async fn get_ticket(&mut self, id: &str) -> Result<String> {
        let data = self
            .send_json(
                Method::POST,
                &format!("/api/cli/file/{id}/ticket"),
                Some(json!({})),
                false,
            )
            .await?;

        let url = data
            .get("url")
            .and_then(Value::as_str)
            .context("Downvid did not return a download link")?;

        let parsed = Url::parse(url).context("Downvid returned an invalid download link")?;
        let host = parsed.host_str().unwrap_or("");
        let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
        let secure = parsed.scheme() == "https" || (parsed.scheme() == "http" && loopback);
        if !secure {
            bail!("Refusing to download from an insecure link.");
        }

        Ok(url.to_string())
    }

    pub async fn download_file(
        &self,
        ticket_url: &str,
        output: Option<&Path>,
        id: &str,
        force: bool,
        quiet: bool,
    ) -> Result<Downloaded> {
        let res = self
            .http
            .get(ticket_url)
            .send()
            .await
            .context("Could not connect to the download server")?;

        let status = res.status();
        if !status.is_success() {
            let text = res.text().await.unwrap_or_default();
            bail!("{}", error_message(status, &text));
        }

        let filename = header_filename(&res).unwrap_or_else(|| format!("downvid-{id}.bin"));
        let dest = destination(output, &filename);

        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                bail!("Output folder does not exist: {}", parent.display());
            }
        }
        if dest.is_dir() {
            bail!("Output path is a folder: {}", dest.display());
        }
        if dest.exists() && !force {
            bail!(
                "{} already exists. Choose another --output or pass --force.",
                dest.display()
            );
        }

        let total = res.content_length();
        let show_progress = !quiet && std::io::stderr().is_terminal();
        let progress = if show_progress {
            let bar = ProgressBar::new(total.unwrap_or(0));
            let template = if total.is_some() {
                "{spinner:.green} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})"
            } else {
                "{spinner:.green} {bytes} ({bytes_per_sec})"
            };
            bar.set_style(
                ProgressStyle::with_template(template)
                    .unwrap_or_else(|_| ProgressStyle::default_bar())
                    .progress_chars("=>-"),
            );
            bar.enable_steady_tick(Duration::from_millis(120));
            bar
        } else {
            ProgressBar::with_draw_target(None::<u64>, ProgressDrawTarget::hidden())
        };

        let part = part_path(&dest);
        let result: Result<u64> = async {
            let mut file = tokio::fs::File::create(&part)
                .await
                .with_context(|| format!("Could not create {}", part.display()))?;

            let mut stream = res.bytes_stream();
            let mut written: u64 = 0;
            loop {
                let next = tokio::time::timeout(Duration::from_secs(60), stream.next())
                    .await
                    .context("The download stalled")?;
                let Some(chunk) = next else {
                    break;
                };
                let chunk = chunk.context("The download was interrupted")?;
                file.write_all(&chunk).await?;
                written += chunk.len() as u64;
                progress.inc(chunk.len() as u64);
            }
            file.flush().await?;
            file.sync_all().await?;
            drop(file);

            if dest.exists() {
                tokio::fs::remove_file(&dest)
                    .await
                    .with_context(|| format!("Could not replace {}", dest.display()))?;
            }
            tokio::fs::rename(&part, &dest)
                .await
                .with_context(|| format!("Could not save {}", dest.display()))?;
            Ok(written)
        }
        .await;

        progress.finish_and_clear();

        match result {
            Ok(bytes) => Ok(Downloaded { path: dest, bytes }),
            Err(error) => {
                let _ = tokio::fs::remove_file(&part).await;
                Err(error)
            }
        }
    }
}

fn header_filename(res: &reqwest::Response) -> Option<String> {
    let value = res
        .headers()
        .get(reqwest::header::CONTENT_DISPOSITION)?
        .to_str()
        .ok()?;
    let lower = value.to_ascii_lowercase();
    let index = lower.find("filename=")?;
    let rest = &value[index + "filename=".len()..];
    let raw = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("")
    } else {
        rest.split(';').next().unwrap_or("").trim()
    };
    sanitize_filename(raw)
}

fn sanitize_filename(raw: &str) -> Option<String> {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('.');
    let cleaned: String = base
        .chars()
        .filter(|ch| !ch.is_control())
        .map(|ch| match ch {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            other => other,
        })
        .take(180)
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn destination(output: Option<&Path>, filename: &str) -> PathBuf {
    match output {
        None => PathBuf::from(filename),
        Some(path) => {
            let text = path.to_string_lossy();
            let is_dir = path.is_dir() || text.ends_with('/') || text.ends_with('\\');
            if is_dir {
                path.join(filename)
            } else {
                path.to_path_buf()
            }
        }
    }
}

fn part_path(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_else(|| "download".to_string());
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!(".{name}.part"))
}
