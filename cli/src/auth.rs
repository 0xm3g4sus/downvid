use crate::api::{error_message, normalize_base_url, now_epoch};
use crate::session::{self, Session};
use anyhow::{bail, Context, Result};
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    expires_in: i64,
    device_id: String,
}

fn random_b64(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

pub async fn login(raw_base_url: &str, no_browser: bool) -> Result<()> {
    let base = normalize_base_url(raw_base_url)?;

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("Could not open a local callback port")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let state = random_b64(32);
    let verifier = random_b64(32);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));

    let mut authorize = Url::parse(&format!("{base}/cli/authorize"))?;
    authorize
        .query_pairs_mut()
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    if no_browser {
        println!("Open this link in your browser to authorize this device:\n");
        println!("  {authorize}\n");
    } else {
        println!("Opening your browser to authorize this device…\n");
        println!("If nothing opens, visit:\n\n  {authorize}\n");
        let _ = open::that_detached(authorize.as_str());
    }
    println!("Waiting for approval (Ctrl+C to cancel)…");

    let code = wait_for_callback(listener, &state).await?;
    let session = exchange_code(&base, &code, &verifier, &redirect_uri).await?;
    session::save(&session)?;

    println!("\nSigned in. Device: {}", session.device_id);
    println!("Credentials are stored in your system keyring (or a 0600 config file).");
    Ok(())
}

async fn exchange_code(
    base: &str,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<Session> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("downvid-cli/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let res = http
        .post(format!("{base}/api/cli/token"))
        .json(&json!({
            "code": code,
            "codeVerifier": verifier,
            "redirectUri": redirect_uri,
        }))
        .send()
        .await
        .context("Could not reach Downvid to finish signing in")?;

    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("{}", error_message(status, &text));
    }

    let token: TokenResponse =
        serde_json::from_str(&text).context("Unexpected response from Downvid")?;

    Ok(Session {
        base_url: base.to_string(),
        device_id: token.device_id.clone(),
        client_id: format!("cli-{}", token.device_id),
        access_token: token.access_token,
        access_expires_at: now_epoch() + token.expires_in,
        refresh_token: token.refresh_token,
    })
}

async fn wait_for_callback(listener: TcpListener, expected_state: &str) -> Result<String> {
    let deadline = tokio::time::Instant::now() + LOGIN_TIMEOUT;

    loop {
        let (mut stream, _) = match tokio::time::timeout_at(deadline, listener.accept()).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(error)) => return Err(error).context("Local callback listener failed"),
            Err(_) => bail!("Sign-in timed out. Run `downvid login` again."),
        };

        let target = match read_request_target(&mut stream).await {
            Ok(target) => target,
            Err(_) => {
                let _ = respond(&mut stream, "400 Bad Request", "Invalid request.").await;
                continue;
            }
        };

        let parsed = match Url::parse(&format!("http://127.0.0.1{target}")) {
            Ok(url) => url,
            Err(_) => {
                let _ = respond(&mut stream, "400 Bad Request", "Invalid request.").await;
                continue;
            }
        };

        if parsed.path() != "/callback" {
            let _ = respond(&mut stream, "404 Not Found", "Not found.").await;
            continue;
        }

        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut error: Option<String> = None;

        for (key, value) in parsed.query_pairs() {
            match key.as_ref() {
                "code" => code = Some(value.into_owned()),
                "state" => state = Some(value.into_owned()),
                "error" => error = Some(value.into_owned()),
                _ => {}
            }
        }

        if let Some(error) = error {
            let body = page(
                "Authorization cancelled",
                "You can close this tab and return to the terminal.",
            );
            let _ = respond(&mut stream, "400 Bad Request", &body).await;
            bail!("Authorization was cancelled: {error}");
        }

        if state.as_deref() != Some(expected_state) {
            let body = page(
                "Sign-in expired",
                "Return to the terminal and run `downvid login` again.",
            );
            let _ = respond(&mut stream, "400 Bad Request", &body).await;
            bail!("The sign-in response did not match this request. Run `downvid login` again.");
        }

        let Some(code) = code else {
            let body = page(
                "Invalid response",
                "Return to the terminal and run `downvid login` again.",
            );
            let _ = respond(&mut stream, "400 Bad Request", &body).await;
            bail!("Downvid did not return an authorization code.");
        };

        let body = page(
            "Device authorized",
            "You can close this tab and return to the terminal.",
        );
        let _ = respond(&mut stream, "200 OK", &body).await;
        return Ok(code);
    }
}

async fn read_request_target(stream: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let mut chunk = [0u8; 1024];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .context("callback read timed out")??;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.windows(4).any(|window| window == b"\r\n\r\n") || buf.len() > 16_384 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let target = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .context("missing request target")?;
    Ok(target.to_string())
}

async fn respond(stream: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

fn page(title: &str, message: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title} · Downvid</title></head><body style=\"font-family:system-ui,sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#efe8d8;color:#1b1814\"><main style=\"max-width:26rem;padding:2rem;text-align:center\"><h1 style=\"font-size:1.5rem;margin:0 0 .75rem\">{title}</h1><p style=\"margin:0;color:#5a5346;line-height:1.5\">{message}</p></main></body></html>"
    )
}
