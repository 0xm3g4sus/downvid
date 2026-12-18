mod api;
mod auth;
mod session;

use anyhow::{bail, Context, Result};
use api::Api;
use clap::{Parser, Subcommand};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use serde_json::json;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "downvid",
    version,
    about = "Download videos, photos and music through Downvid"
)]
struct Cli {
    /// Downvid website URL
    #[arg(
        long,
        global = true,
        env = "DOWNVID_BASE_URL",
        default_value = "https://downvid-delta.vercel.app"
    )]
    base_url: String,

    /// Seconds to wait for API requests
    #[arg(
        long,
        global = true,
        env = "DOWNVID_HTTP_TIMEOUT",
        default_value_t = 60
    )]
    timeout: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Authorize this computer through your browser
    Login {
        /// Print the link instead of opening a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Remove saved credentials from this computer
    Logout,
    /// Show the device this computer is signed in as
    Whoami,
    /// Download a video or photo from a supported link
    Download {
        /// Link to a video or photo
        url: String,
        /// File or folder to save to
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Overwrite the file if it already exists
        #[arg(long)]
        force: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Search for a song and download the selected audio
    Music {
        /// Song or artist name
        #[arg(required = true)]
        query: Vec<String>,
        /// Pick the match by number instead of being asked
        #[arg(long)]
        pick: Option<usize>,
        /// File or folder to save to
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Overwrite the file if it already exists
        #[arg(long)]
        force: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Login { no_browser } => auth::login(&cli.base_url, no_browser).await,
        Command::Logout => {
            session::clear()?;
            println!("Signed out. Saved credentials were removed from this computer.");
            Ok(())
        }
        Command::Whoami => {
            let mut api = Api::new(&cli.base_url, cli.timeout)?;
            let (device_id, remaining) = api.whoami().await?;
            println!("Device: {device_id}");
            println!("Server: {}", api.base());
            println!("Signed in. Access valid for {} more.", minutes(remaining));
            Ok(())
        }
        Command::Download {
            url,
            output,
            force,
            json,
        } => {
            let mut api = Api::new(&cli.base_url, cli.timeout)?;
            let id = api.start_download(&url).await?;
            wait_with_progress(&mut api, &id, json).await?;
            let ticket = api.get_ticket(&id).await?;
            let downloaded = api
                .download_file(&ticket, output.as_deref(), &id, force, json)
                .await?;
            report(&id, &downloaded, json)
        }
        Command::Music {
            query,
            pick,
            output,
            force,
            json,
        } => {
            let query = query.join(" ").trim().to_string();
            if query.is_empty() {
                bail!("Enter a song or artist name.");
            }
            if json && pick.is_none() {
                bail!("Use --pick N when combining music with --json.");
            }

            let mut api = Api::new(&cli.base_url, cli.timeout)?;
            let search = api.search_music(&query).await?;
            if search.options.is_empty() {
                bail!("No songs found for \"{query}\".");
            }

            let selected = match pick {
                Some(index) => {
                    if index == 0 || index > search.options.len() {
                        bail!("Pick a number between 1 and {}.", search.options.len());
                    }
                    search.options[index - 1].clone()
                }
                None => prompt_for_option(&search.options, &query)?,
            };

            let id = api
                .start_music_download(&search.session_id, &selected.id)
                .await?;
            wait_with_progress(&mut api, &id, json).await?;
            let ticket = api.get_ticket(&id).await?;
            let downloaded = api
                .download_file(&ticket, output.as_deref(), &id, force, json)
                .await?;
            report(&id, &downloaded, json)
        }
    }
}

fn prompt_for_option(options: &[api::MusicOption], query: &str) -> Result<api::MusicOption> {
    if !std::io::stdin().is_terminal() {
        bail!("Several matches found. Re-run with --pick N.");
    }

    println!("Matches for \"{query}\":");
    for (index, option) in options.iter().enumerate() {
        println!("  {:>2}. {}", index + 1, option.label);
    }
    print!("Pick a song [1-{}]: ", options.len());
    std::io::stdout().flush()?;

    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    let pick: usize = input.trim().parse().context("Enter a number")?;
    if pick == 0 || pick > options.len() {
        bail!("Pick a number between 1 and {}.", options.len());
    }
    Ok(options[pick - 1].clone())
}

async fn wait_with_progress(api: &mut Api, id: &str, quiet: bool) -> Result<()> {
    let show = !quiet && std::io::stderr().is_terminal();
    let bar = if show {
        let bar = ProgressBar::new_spinner();
        bar.set_style(
            ProgressStyle::with_template("{spinner:.green} {msg}").expect("valid spinner template"),
        );
        bar.enable_steady_tick(Duration::from_millis(120));
        bar.set_message("Starting download…");
        bar
    } else {
        ProgressBar::with_draw_target(None::<u64>, ProgressDrawTarget::hidden())
    };

    let result = api
        .wait_until_ready(id, |progress| {
            bar.set_message(format!("Waiting for Downvid… {progress}%"));
        })
        .await;

    bar.finish_and_clear();
    result
}

fn report(id: &str, downloaded: &api::Downloaded, json: bool) -> Result<()> {
    if json {
        println!(
            "{}",
            json!({
                "id": id,
                "path": downloaded.path,
                "bytes": downloaded.bytes,
            })
        );
    } else {
        println!(
            "Saved {} ({})",
            downloaded.path.display(),
            human_bytes(downloaded.bytes)
        );
    }
    Ok(())
}

fn minutes(seconds: i64) -> String {
    if seconds < 60 {
        format!("{seconds}s")
    } else {
        format!("{}m", seconds / 60)
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
