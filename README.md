# Browser Isolation PoC

A Python-based browser isolation proof of concept. Web content is fetched and rendered in an isolated headless Chromium process on the server. Only a JPEG pixel stream is sent to the user's browser — no JavaScript, DOM, or active content from remote sites ever reaches the client device.

## Architecture

```
User Browser          Gateway (Flask)           Isolated Session
    │                      │                     (Playwright/Chromium)
    │  WebSocket connect    │                          │
    │─────────────────────►│  spawn session            │
    │                      │─────────────────────────►│
    │                      │                          │
    │  navigate(url)        │  policy check            │
    │─────────────────────►│  ISOLATE/BLOCK/READONLY  │
    │                      │  goto(url)               │
    │                      │─────────────────────────►│
    │                      │  screenshot() loop        │
    │   JPEG frame stream   │◄─────────────────────────│
    │◄─────────────────────│                          │
    │                      │                          │
    │  click / key / scroll │  forward input           │
    │─────────────────────►│─────────────────────────►│
```

## Components

| File | Purpose |
|---|---|
| `gateway.py` | Flask + Socket.IO server — session management, streaming, input handling |
| `isolated_browser.py` | Playwright-based isolated Chromium session wrapper |
| `policy.py` | URL policy engine — PASS / ISOLATE / BLOCK / READONLY decisions |

## Requirements

- Python 3.10+
- Playwright (with Chromium)
- Flask, Flask-SocketIO, Pillow

## Setup

```bash
# Install Python dependencies
pip install flask flask-socketio playwright pillow

# Install the Playwright-managed Chromium browser
python -m playwright install chromium
python -m playwright install-deps chromium   # Linux only
```

## Run

```bash
python gateway.py
# or on a specific port:
python gateway.py 8080
```

Then open **http://localhost:5000** in your browser.

## Policy Configuration

Edit `policy.py` to customise rules:

- **`PASSTHROUGH_DOMAINS`** — served directly, not isolated (e.g. intranet sites)
- **`BLOCKED_PATTERNS`** — regex patterns matched against the URL; matching URLs are blocked
- **`READONLY_DOMAINS`** — isolated but with form submission and file uploads disabled

Everything else is isolated by default.

## PoC Limitations (known)

- Single-process, no containerisation — for demo only
- No authentication on the gateway
- No CDR (file download sanitisation) — downloads are blocked at the session layer
- No persistent audit logging
- One Chromium process per connected user — does not scale
