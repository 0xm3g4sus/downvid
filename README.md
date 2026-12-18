# Downvid

Download videos, photos and music from YouTube, TikTok, Instagram, Facebook,
Pinterest, Twitter / X, Reddit, Vimeo and Dailymotion.

Web: https://downvid.cc/

## Install the downvid CLI

macOS / Linux:

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/0x0Megasus/downvid/releases/latest/download/downvid-installer.sh | sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/0x0Megasus/downvid/releases/latest/download/downvid-installer.ps1 | iex"
```

Prefer to inspect first? Download a platform archive and checksum from the
[releases page](https://github.com/0x0Megasus/downvid/releases).

## Usage

```bash
downvid login
downvid download "https://www.youtube.com/watch?v=..." -o ~/Downloads
downvid music "artist - song" --pick 1
downvid whoami
downvid logout
```

Flags: `--base-url`, `--json`, `--output`, `--force`.
