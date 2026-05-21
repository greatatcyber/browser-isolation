"""
Browser Isolation Gateway
--------------------------
Flask + Socket.IO server that:
  1. Serves the thin-client HTML page
  2. Manages isolated browser sessions (one per connected client)
  3. Streams screenshots to the client over WebSocket
  4. Accepts navigation and input commands from the client
  5. Enforces policy decisions before any navigation

Threading model
---------------
Each session owns a single asyncio event loop running on a dedicated thread.
ALL async Playwright calls are dispatched onto that loop via
asyncio.run_coroutine_threadsafe(), which means Playwright always runs on the
loop it was created on.  This avoids the "new loop per call" bug where
screenshots silently fail because the Playwright context belongs to a
different loop.
"""

import asyncio
import base64
import logging
import os
import threading
import time
import uuid
from concurrent.futures import Future
from typing import Dict

from flask import Flask, make_response, redirect, render_template_string, request, url_for
from flask_socketio import SocketIO, emit

import auth
import policy
from isolated_browser import IsolatedSession

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "ISOLATION_SECRET_KEY",
    "dev-key-change-this-in-production-use-ISOLATION_SECRET_KEY-env-var",
)
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")
auth.init_auth(app)

# session_id -> SessionRunner
sessions: Dict[str, "SessionRunner"] = {}
# socket sid -> session_id
sid_to_session: Dict[str, str] = {}

# Streaming rates
STREAM_IDLE_INTERVAL   = 0.5    # seconds between polls when page is static (2/s)
STREAM_ACTIVE_INTERVAL = 0.05   # seconds between polls after input / during load (20/s)
STREAM_ACTIVE_WINDOW   = 2.0    # seconds to stay in active mode after last input


# ---------------------------------------------------------------------------
# SessionRunner — owns a persistent event loop + session lifecycle
# ---------------------------------------------------------------------------

class SessionRunner:
    """
    Wraps an IsolatedSession together with a dedicated asyncio event loop
    running on its own background thread.  All coroutines are submitted via
    run() so Playwright always executes on the loop it was started on.
    """

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.session = IsolatedSession(session_id)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name=f"loop-{session_id[:8]}")
        self._thread.start()

    def _run_loop(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def run(self, coro):
        """Submit a coroutine to the session's loop and block until done."""
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=30)

    def run_nowait(self, coro):
        """Submit a coroutine and return a Future (non-blocking)."""
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def start(self):
        self.run(self.session.start())

    def close(self):
        try:
            self.run(self.session.close())
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)

    @property
    def is_ready(self):
        return self.session.is_ready


# ---------------------------------------------------------------------------
# Thin client HTML (served at /)
# ---------------------------------------------------------------------------

THIN_CLIENT_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Isolated Browser</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/socket.io/4.7.5/socket.io.min.js"></script>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Syne:wght@400;700&display=swap');

  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  :root {
    --bg: #0d0f12;
    --surface: #13161b;
    --border: #1f2530;
    --accent: #00e5ff;
    --accent2: #ff6b35;
    --warn: #ffd166;
    --block: #ff4757;
    --readonly: #a29bfe;
    --pass: #2ed573;
    --text: #e2e8f0;
    --muted: #64748b;
    --bar-h: 48px;
  }

  html, body {
    height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: 'Syne', sans-serif;
    overflow: hidden;
  }

  /* ── Top bar ── */
  #topbar {
    height: var(--bar-h);
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 12px;
    position: relative;
    z-index: 10;
  }

  #logo {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.15em;
    color: var(--accent);
    text-transform: uppercase;
    white-space: nowrap;
    margin-right: 4px;
  }

  #nav-back, #nav-fwd, #nav-reload {
    background: none;
    border: 1px solid var(--border);
    color: var(--muted);
    width: 28px; height: 28px;
    border-radius: 4px;
    cursor: pointer;
    font-size: 13px;
    display: flex; align-items: center; justify-content: center;
    transition: border-color .15s, color .15s;
    flex-shrink: 0;
  }
  #nav-back:hover, #nav-fwd:hover, #nav-reload:hover {
    border-color: var(--accent);
    color: var(--accent);
  }

  #url-form {
    flex: 1;
    display: flex;
    gap: 6px;
    align-items: center;
  }

  #url-input {
    flex: 1;
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    padding: 5px 10px;
    border-radius: 4px;
    outline: none;
    transition: border-color .15s;
    min-width: 0;
  }
  #url-input:focus { border-color: var(--accent); }

  #go-btn {
    background: var(--accent);
    color: #000;
    border: none;
    font-family: 'Syne', sans-serif;
    font-weight: 700;
    font-size: 11px;
    letter-spacing: .08em;
    padding: 5px 14px;
    border-radius: 4px;
    cursor: pointer;
    white-space: nowrap;
    transition: opacity .15s;
    flex-shrink: 0;
  }
  #go-btn:hover { opacity: .85; }

  #policy-badge {
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    font-weight: 600;
    letter-spacing: .1em;
    padding: 3px 8px;
    border-radius: 3px;
    text-transform: uppercase;
    flex-shrink: 0;
    opacity: 0;
    transition: opacity .2s;
  }
  #policy-badge.visible { opacity: 1; }
  #policy-badge.ISOLATE  { background: #00e5ff22; color: var(--accent); border: 1px solid var(--accent); }
  #policy-badge.READONLY { background: #a29bfe22; color: var(--readonly); border: 1px solid var(--readonly); }
  #policy-badge.PASS     { background: #2ed57322; color: var(--pass); border: 1px solid var(--pass); }
  #policy-badge.BLOCK    { background: #ff475722; color: var(--block); border: 1px solid var(--block); }

  #user-info {
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    color: var(--muted);
    white-space: nowrap;
    flex-shrink: 0;
  }

  #logout-btn {
    background: none;
    border: 1px solid var(--border);
    color: var(--muted);
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    padding: 3px 8px;
    border-radius: 4px;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: border-color .15s, color .15s;
    text-decoration: none;
    display: flex; align-items: center;
  }
  #logout-btn:hover { border-color: var(--accent); color: var(--accent); }
    border-radius: 50%;
    background: var(--muted);
    flex-shrink: 0;
    transition: background .3s;
  }
  #status-dot.connected { background: var(--pass); box-shadow: 0 0 6px var(--pass); }
  #status-dot.streaming { background: var(--accent); box-shadow: 0 0 6px var(--accent); }

  /* ── Main area ── */
  #main {
    height: calc(100vh - var(--bar-h) - 24px);
    position: relative;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  /* ── Viewport ── */
  #viewport-wrap {
    flex: 1;
    position: relative;
    overflow: hidden;
    background: #000;
    cursor: crosshair;
  }

  #remote-view {
    display: block;
    width: 100%;
    height: 100%;
    object-fit: contain;
    object-position: top left;
    user-select: none;
    -webkit-user-drag: none;
  }

  /* overlay shown on BLOCK or before first load */
  #overlay {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    background: var(--bg);
    z-index: 5;
    transition: opacity .3s;
  }
  #overlay.hidden { opacity: 0; pointer-events: none; }

  #overlay-icon { font-size: 48px; }
  #overlay-title {
    font-size: 18px;
    font-weight: 700;
    letter-spacing: .05em;
  }
  #overlay-msg {
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    color: var(--muted);
    text-align: center;
    max-width: 400px;
  }

  /* readonly banner */
  #readonly-banner {
    background: #a29bfe22;
    border-top: 1px solid var(--readonly);
    color: var(--readonly);
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    text-align: center;
    padding: 3px;
    letter-spacing: .08em;
    display: none;
  }
  #readonly-banner.visible { display: block; }

  /* ── Status bar ── */
  #statusbar {
    height: 24px;
    background: var(--surface);
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    padding: 0 12px;
    gap: 16px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    color: var(--muted);
  }
  #statusbar span { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  #status-url { flex: 1; min-width: 0; }
</style>
</head>
<body>

<div id="topbar">
  <span id="logo">⬡ Isolated</span>
  <button id="nav-back" title="Back">&#8592;</button>
  <button id="nav-fwd" title="Forward">&#8594;</button>
  <button id="nav-reload" title="Reload">&#8635;</button>
  <form id="url-form" onsubmit="return false;">
    <input id="url-input" type="text" placeholder="Enter URL to browse safely…" autocomplete="off" spellcheck="false"/>
    <button id="go-btn" type="button">GO</button>
  </form>
  <span id="policy-badge">ISOLATE</span>
  <span id="user-info">{{ current_user }}</span>
  <a id="logout-btn" href="/logout">Sign out</a>
  <div id="status-dot"></div>
</div>

<div id="main">
  <div id="viewport-wrap">
    <img id="remote-view" src="" alt="Remote browser view" draggable="false"/>
    <div id="overlay">
      <div id="overlay-icon">🛡️</div>
      <div id="overlay-title">Browser Isolation Active</div>
      <div id="overlay-msg">Enter a URL above to begin browsing safely.<br>All content executes remotely — nothing reaches your device.</div>
    </div>
  </div>
  <div id="readonly-banner">⚠ READ-ONLY MODE — form submissions and uploads are disabled on this site</div>
  <div id="statusbar">
    <span id="status-label">Connecting…</span>
    <span id="status-url"></span>
    <span id="fps-label"></span>
  </div>
</div>

<script>
const socket = io();

const img         = document.getElementById('remote-view');
const urlInput    = document.getElementById('url-input');
const goBtn       = document.getElementById('go-btn');
const backBtn     = document.getElementById('nav-back');
const fwdBtn      = document.getElementById('nav-fwd');
const reloadBtn   = document.getElementById('nav-reload');
const overlay     = document.getElementById('overlay');
const overlayIcon = document.getElementById('overlay-icon');
const overlayTitle= document.getElementById('overlay-title');
const overlayMsg  = document.getElementById('overlay-msg');
const badge       = document.getElementById('policy-badge');
const statusDot   = document.getElementById('status-dot');
const statusLabel = document.getElementById('status-label');
const statusUrl   = document.getElementById('status-url');
const fpsLabel    = document.getElementById('fps-label');
const roBanner    = document.getElementById('readonly-banner');
const viewport    = document.getElementById('viewport-wrap');

let frameCount = 0, lastFpsTime = Date.now();
let currentPolicy = 'ISOLATE';
let isReadonly = false;
let imgW = 1280, imgH = 800;   // remote viewport size

// ── Socket events ────────────────────────────────────────────────────────

socket.on('connect', () => {
  statusDot.className = 'connected';
  statusLabel.textContent = 'Connected';
});

socket.on('disconnect', () => {
  statusDot.className = '';
  statusLabel.textContent = 'Disconnected';
});

socket.on('frame', data => {
  img.src = 'data:image/jpeg;base64,' + data.image;
  overlay.classList.add('hidden');
  statusDot.className = 'streaming';
  frameCount++;
  const now = Date.now();
  if (now - lastFpsTime >= 1000) {
    fpsLabel.textContent = frameCount + ' fps';
    frameCount = 0; lastFpsTime = now;
  }
});

socket.on('nav_result', data => {
  if (data.ok) {
    urlInput.value = data.url || urlInput.value;
    statusUrl.textContent = data.url || '';
    if (data.policy) setPolicyBadge(data.policy);
    if (data.readonly !== undefined) setReadonly(data.readonly);
  } else {
    showOverlay('⚠️', 'Navigation Failed', data.error || 'Unknown error');
  }
});

socket.on('blocked', data => {
  showOverlay('🚫', 'Site Blocked', data.reason || 'This URL is blocked by policy.');
  setPolicyBadge('BLOCK');
  statusUrl.textContent = '';
});

socket.on('policy_decision', data => {
  setPolicyBadge(data.decision);
  setReadonly(data.decision === 'READONLY');
});

// ── Navigation ───────────────────────────────────────────────────────────

function navigate(url) {
  url = url.trim();
  if (!url) return;
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  urlInput.value = url;
  socket.emit('navigate', { url });
  statusLabel.textContent = 'Navigating…';
}

goBtn.addEventListener('click', () => navigate(urlInput.value));
urlInput.addEventListener('keydown', e => { if (e.key === 'Enter') navigate(urlInput.value); });
backBtn.addEventListener('click', () => socket.emit('go_back'));
fwdBtn.addEventListener('click', () => socket.emit('go_forward'));
reloadBtn.addEventListener('click', () => navigate(urlInput.value));

// ── Mouse input ──────────────────────────────────────────────────────────

/**
 * Map a mouse event on the <img> element to remote viewport coordinates.
 *
 * object-fit:contain means the image is scaled to fit while preserving its
 * aspect ratio, anchored top-left.  The element rect may be wider/taller
 * than the rendered image, leaving blank space on the right or bottom.
 * We must compute the actual rendered image dimensions and offset so that
 * clicks in the blank area are clamped and clicks on the image map correctly.
 */
function toRemoteCoords(e) {
  const rect = img.getBoundingClientRect();
  const elemW = rect.width;
  const elemH = rect.height;
  const imgAspect = imgW / imgH;
  const elemAspect = elemW / elemH;

  let renderW, renderH, offsetX, offsetY;
  if (imgAspect > elemAspect) {
    // Image is wider relative to element — pillarbox top/bottom (but we're top-anchored)
    renderW = elemW;
    renderH = elemW / imgAspect;
    offsetX = 0;
    offsetY = 0;   // object-position: top left
  } else {
    // Image is taller relative to element — letterbox left/right (but we're left-anchored)
    renderH = elemH;
    renderW = elemH * imgAspect;
    offsetX = 0;   // object-position: top left
    offsetY = 0;
  }

  const localX = e.clientX - rect.left - offsetX;
  const localY = e.clientY - rect.top  - offsetY;

  // Clamp to rendered image bounds
  const clampedX = Math.max(0, Math.min(localX, renderW));
  const clampedY = Math.max(0, Math.min(localY, renderH));

  return {
    x: Math.round(clampedX * (imgW / renderW)),
    y: Math.round(clampedY * (imgH / renderH)),
  };
}

viewport.addEventListener('click', e => {
  const { x, y } = toRemoteCoords(e);
  socket.emit('click', { x, y });
});

viewport.addEventListener('wheel', e => {
  e.preventDefault();
  socket.emit('scroll', { delta_y: Math.round(e.deltaY) });
}, { passive: false });

// ── Keyboard input ───────────────────────────────────────────────────────

document.addEventListener('keydown', e => {
  if (document.activeElement === urlInput) return;
  if (isReadonly) return;  // Block all keyboard input in readonly mode

  const specials = ['Backspace','Delete','Enter','Tab','Escape',
                    'ArrowUp','ArrowDown','ArrowLeft','ArrowRight',
                    'Home','End','PageUp','PageDown'];
  if (specials.includes(e.key)) {
    e.preventDefault();
    socket.emit('key_press', { key: e.key });
  } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) {
    socket.emit('type_text', { text: e.key });
  }
});

// ── Helpers ───────────────────────────────────────────────────────────────

function setPolicyBadge(decision) {
  currentPolicy = decision;
  badge.textContent = decision;
  badge.className = 'visible ' + decision;
}

function setReadonly(val) {
  isReadonly = val;
  roBanner.className = val ? 'visible' : '';
  viewport.style.cursor = val ? 'not-allowed' : 'crosshair';
}

function showOverlay(icon, title, msg) {
  overlayIcon.textContent = icon;
  overlayTitle.textContent = title;
  overlayMsg.textContent = msg;
  overlay.classList.remove('hidden');
  statusDot.className = 'connected';
  statusLabel.textContent = title;
}
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Login page HTML
# ---------------------------------------------------------------------------

LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Isolated Browser — Sign In</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Syne:wght@400;700&display=swap');
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0d0f12; --surface: #13161b; --border: #1f2530;
    --accent: #00e5ff; --text: #e2e8f0; --muted: #64748b;
    --error: #ff4757;
  }
  html, body {
    height: 100%; background: var(--bg); color: var(--text);
    font-family: 'Syne', sans-serif;
    display: flex; align-items: center; justify-content: center;
  }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 40px 36px; width: 340px;
  }
  .logo {
    font-size: 11px; font-weight: 700; letter-spacing: 0.2em;
    color: var(--accent); text-transform: uppercase; margin-bottom: 28px;
  }
  h1 { font-size: 20px; font-weight: 700; margin-bottom: 24px; }
  label {
    display: block; font-size: 11px; font-weight: 700;
    letter-spacing: .1em; text-transform: uppercase;
    color: var(--muted); margin-bottom: 6px;
  }
  input[type=text], input[type=password] {
    width: 100%; background: var(--bg); border: 1px solid var(--border);
    color: var(--text); font-family: 'JetBrains Mono', monospace;
    font-size: 13px; padding: 9px 12px; border-radius: 4px;
    outline: none; margin-bottom: 18px; transition: border-color .15s;
  }
  input:focus { border-color: var(--accent); }
  button {
    width: 100%; background: var(--accent); color: #000;
    border: none; font-family: 'Syne', sans-serif; font-weight: 700;
    font-size: 13px; letter-spacing: .08em; padding: 10px;
    border-radius: 4px; cursor: pointer; transition: opacity .15s;
    margin-top: 4px;
  }
  button:hover { opacity: .85; }
  .error {
    background: #ff475718; border: 1px solid var(--error);
    color: var(--error); font-family: 'JetBrains Mono', monospace;
    font-size: 12px; padding: 10px 12px; border-radius: 4px;
    margin-bottom: 18px;
  }
</style>
</head>
<body>
<div class="card">
  <div class="logo">⬡ Isolated Browser</div>
  <h1>Sign In</h1>
  {% if error %}
  <div class="error">{{ error }}</div>
  {% endif %}
  <form method="POST" action="/login">
    <input type="hidden" name="next" value="{{ next }}">
    <label for="username">Username</label>
    <input type="text" id="username" name="username" autocomplete="username"
           autofocus value="{{ username }}">
    <label for="password">Password</label>
    <input type="password" id="password" name="password" autocomplete="current-password">
    <button type="submit">Sign In</button>
  </form>
</div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Flask routes
# ---------------------------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    # Already authenticated — send straight to app
    if auth.get_current_user():
        return redirect(url_for("index"))

    error = None
    username = ""
    next_url = request.args.get("next") or request.form.get("next") or "/"

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            error = "Username and password are required."
        elif not auth.verify_password(username, password):
            logger.warning(f"Failed login attempt for '{username}' from {request.remote_addr}")
            error = "Invalid username or password."
        else:
            logger.info(f"Successful login: '{username}' from {request.remote_addr}")
            response = make_response(redirect(next_url if next_url.startswith("/") else "/"))
            response.set_cookie(
                auth.SESSION_COOKIE,
                auth.make_session_cookie(username),
                httponly=True,
                samesite="Lax",
                max_age=auth.SESSION_MAX_AGE,
            )
            return response

    return render_template_string(LOGIN_HTML, error=error, username=username, next=next_url)


@app.route("/logout")
def logout():
    response = make_response(redirect(url_for("login")))
    response.delete_cookie(auth.SESSION_COOKIE)
    username = auth.get_current_user()
    if username:
        logger.info(f"User '{username}' logged out")
    return response


@app.route("/")
@auth.login_required
def index():
    return render_template_string(THIN_CLIENT_HTML, current_user=auth.get_current_user())


# ---------------------------------------------------------------------------
# Socket.IO event handlers
# ---------------------------------------------------------------------------

@socketio.on("connect")
@auth.socketio_login_required
def on_connect():
    sid = request.sid
    username = auth.get_current_user()
    session_id = str(uuid.uuid4())
    sid_to_session[sid] = session_id
    logger.info(f"Client connected: user='{username}' sid={sid} -> session={session_id}")

    runner = SessionRunner(session_id)
    sessions[session_id] = runner

    # Start the Playwright session on its dedicated loop (blocks until ready)
    def _start():
        try:
            runner.start()
            logger.info(f"[{session_id}] Ready")
        except Exception as e:
            logger.error(f"[{session_id}] Failed to start: {e}")

    t = threading.Thread(target=_start, daemon=True)
    t.start()
    t.join(timeout=20)

    _start_stream(sid, session_id)


@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    session_id = sid_to_session.pop(sid, None)
    if session_id and session_id in sessions:
        runner = sessions.pop(session_id)
        threading.Thread(target=runner.close, daemon=True).start()
        logger.info(f"Client disconnected: session {session_id} destroyed")


@socketio.on("navigate")
def on_navigate(data):
    sid = request.sid
    url = data.get("url", "").strip()
    session_id = sid_to_session.get(sid)
    if not session_id or session_id not in sessions:
        emit("nav_result", {"ok": False, "error": "No session"})
        return

    decision, reason = policy.evaluate(url)
    logger.info(f"[{session_id}] Policy: {decision} — {url} ({reason})")

    emit("policy_decision", {"decision": decision, "reason": reason})

    if decision == policy.Decision.BLOCK:
        emit("blocked", {"url": url, "reason": reason})
        return

    readonly = (decision == policy.Decision.READONLY)
    runner = sessions[session_id]
    runner.session.readonly = readonly

    def _nav():
        result = runner.run(runner.session.navigate(url))
        runner.session.invalidate_frame_hash()
        result["policy"] = decision
        result["readonly"] = readonly
        socketio.emit("nav_result", result, to=sid)

    threading.Thread(target=_nav, daemon=True).start()


@socketio.on("click")
def on_click(data):
    _run_command(request.sid, "click", data)


@socketio.on("scroll")
def on_scroll(data):
    _run_command(request.sid, "scroll", data)


@socketio.on("type_text")
def on_type(data):
    _run_command(request.sid, "type_text", data)


@socketio.on("key_press")
def on_key(data):
    _run_command(request.sid, "key_press", data)


@socketio.on("go_back")
def on_back():
    sid = request.sid
    session_id = sid_to_session.get(sid)
    if not session_id or session_id not in sessions:
        return
    runner = sessions[session_id]
    def _back():
        result = runner.run(runner.session.go_back())
        runner.session.invalidate_frame_hash()
        socketio.emit("nav_result", result, to=sid)
    threading.Thread(target=_back, daemon=True).start()


@socketio.on("go_forward")
def on_forward():
    sid = request.sid
    session_id = sid_to_session.get(sid)
    if not session_id or session_id not in sessions:
        return
    runner = sessions[session_id]
    def _fwd():
        result = runner.run(runner.session.go_forward())
        runner.session.invalidate_frame_hash()
        socketio.emit("nav_result", result, to=sid)
    threading.Thread(target=_fwd, daemon=True).start()


# ---------------------------------------------------------------------------
# Screenshot streaming
# ---------------------------------------------------------------------------

def _start_stream(sid: str, session_id: str):
    """
    Push frames only when the page has visually changed.

    Adaptive polling:
    - After user input or navigation, poll at STREAM_ACTIVE_INTERVAL (20/s)
      for STREAM_ACTIVE_WINDOW seconds so we capture fast-changing content
      (page load, animations triggered by a click, etc.)
    - Once the page goes quiet, drop back to STREAM_IDLE_INTERVAL (2/s).
      At idle, screenshot_if_changed returns None almost every time, so
      we're just taking a cheap PNG hash and discarding it — no socket
      traffic, minimal CPU.
    """

    def _stream():
        last_input_time = 0.0

        while True:
            if session_id not in sessions:
                break
            runner = sessions[session_id]
            if not runner.is_ready:
                time.sleep(0.1)
                continue

            # Decide poll interval based on how recently input arrived
            since_input = time.monotonic() - last_input_time
            if since_input < STREAM_ACTIVE_WINDOW:
                interval = STREAM_ACTIVE_INTERVAL
            else:
                interval = STREAM_IDLE_INTERVAL

            time.sleep(interval)

            # Check whether the session received input since our last loop
            # (the session exposes this via its hash invalidation flag)
            if runner.session._last_frame_hash is None:
                last_input_time = time.monotonic()

            try:
                frame = runner.run(runner.session.screenshot_if_changed())
            except Exception as e:
                logger.warning(f"[{session_id}] Stream error: {e}")
                continue

            if frame:
                b64 = base64.b64encode(frame).decode()
                socketio.emit("frame", {"image": b64}, to=sid)
                # If page is still changing (we got a frame), stay active
                last_input_time = time.monotonic()

    threading.Thread(target=_stream, daemon=True, name=f"stream-{session_id[:8]}").start()


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _run_command(sid: str, command: str, data: dict):
    session_id = sid_to_session.get(sid)
    if not session_id or session_id not in sessions:
        return
    runner = sessions[session_id]

    async def _coro():
        method = getattr(runner.session, command)
        if command == "click":
            return await method(data["x"], data["y"])
        elif command == "scroll":
            return await method(data["delta_y"])
        elif command == "type_text":
            return await method(data["text"])
        elif command == "key_press":
            return await method(data["key"])

    threading.Thread(target=lambda: runner.run(_coro()), daemon=True).start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    logger.info(f"Starting Browser Isolation Gateway on http://localhost:{port}")
    socketio.run(app, host="0.0.0.0", port=port, debug=False)
