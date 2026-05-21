"""
Isolated Browser Session
------------------------
Wraps a Playwright Chromium instance.  Each Session object represents one
user's isolated browsing context.  It:

  - Fetches and renders pages in a headless Chromium process
  - Takes screenshots and returns them as JPEG bytes
  - Accepts navigation and input commands
  - Enforces read-only mode when required by policy
  - Cleans itself up on close (ephemeral session)
"""

import asyncio
import hashlib
import logging
from playwright.async_api import async_playwright, Page, Browser, BrowserContext

logger = logging.getLogger(__name__)

VIEWPORT = {"width": 1280, "height": 800}
SCREENSHOT_QUALITY = 100   # JPEG quality (0-100); lower = faster streaming


class IsolatedSession:
    def __init__(self, session_id: str, readonly: bool = False):
        self.session_id = session_id
        self.readonly = readonly
        self._playwright = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._page: Page | None = None
        self.current_url: str = "about:blank"
        self.is_ready = False
        self._last_frame_hash: str | None = None   # hash of last emitted frame

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def start(self):
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-translate",
                "--safebrowsing-disable-auto-update",
            ]
        )
        self._context = await self._browser.new_context(
            viewport=VIEWPORT,
            # Block microphone / camera / geolocation in isolated context
            permissions=[],
            geolocation=None,
        )

        # Block resource types that aren't needed and waste bandwidth
        await self._context.route(
            "**/*",
            self._route_handler,
        )

        self._page = await self._context.new_page()

        if self.readonly:
            # Readonly mode: allow clicks and link navigation, but block
            # any attempt to write, paste, or upload content.
            await self._page.add_init_script("""
                (function() {
                    // Block keyboard input into any editable element
                    document.addEventListener('keydown', function(e) {
                        const t = e.target;
                        const editable = t.isContentEditable
                            || t.tagName === 'INPUT'
                            || t.tagName === 'TEXTAREA'
                            || t.tagName === 'SELECT';
                        if (editable) e.stopImmediatePropagation();
                    }, true);

                    document.addEventListener('keypress', function(e) {
                        const t = e.target;
                        if (t.isContentEditable || t.tagName === 'INPUT'
                                || t.tagName === 'TEXTAREA') {
                            e.stopImmediatePropagation();
                            e.preventDefault();
                        }
                    }, true);

                    // Block paste everywhere
                    document.addEventListener('paste', function(e) {
                        e.stopImmediatePropagation();
                        e.preventDefault();
                    }, true);

                    // Block file input dialogs
                    document.addEventListener('click', function(e) {
                        if (e.target.tagName === 'INPUT' && e.target.type === 'file') {
                            e.stopImmediatePropagation();
                            e.preventDefault();
                        }
                    }, true);

                    // Block form submission
                    document.addEventListener('submit', function(e) {
                        e.stopImmediatePropagation();
                        e.preventDefault();
                    }, true);

                    // Make all text inputs and textareas visually and functionally read-only
                    const observer = new MutationObserver(function() {
                        document.querySelectorAll('input:not([type=submit]):not([type=button]):not([type=reset]):not([type=checkbox]):not([type=radio]), textarea')
                            .forEach(function(el) {
                                el.setAttribute('readonly', 'readonly');
                                el.setAttribute('style', (el.getAttribute('style') || '') + '; cursor: not-allowed !important;');
                            });
                        document.querySelectorAll('[contenteditable]')
                            .forEach(function(el) {
                                el.setAttribute('contenteditable', 'false');
                            });
                        document.querySelectorAll('input[type=file]')
                            .forEach(function(el) {
                                el.setAttribute('disabled', 'disabled');
                            });
                    });
                    observer.observe(document.documentElement, { childList: true, subtree: true });
                })();
            """)

        self.is_ready = True
        logger.info(f"[{self.session_id}] Session started (readonly={self.readonly})")

    async def close(self):
        self.is_ready = False
        try:
            if self._context:
                await self._context.close()
            if self._browser:
                await self._browser.close()
            if self._playwright:
                await self._playwright.stop()
        except Exception as e:
            logger.warning(f"[{self.session_id}] Error closing session: {e}")
        logger.info(f"[{self.session_id}] Session closed and destroyed")

    # ------------------------------------------------------------------
    # Routing
    # ------------------------------------------------------------------

    async def _route_handler(self, route):
        """Block resource types that pose risk or waste bandwidth."""
        blocked_types = {"websocket"}   # block raw websockets from page content
        if route.request.resource_type in blocked_types:
            await route.abort()
        else:
            await route.continue_()

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    async def navigate(self, url: str) -> dict:
        if not self.is_ready:
            return {"ok": False, "error": "Session not ready"}
        try:
            await self._page.goto(url, wait_until="domcontentloaded", timeout=15000)
            self.current_url = self._page.url
            return {"ok": True, "url": self.current_url, "title": await self._page.title()}
        except Exception as e:
            logger.warning(f"[{self.session_id}] Navigation error: {e}")
            return {"ok": False, "error": str(e)}

    async def screenshot(self) -> bytes | None:
        """Take a screenshot unconditionally. Used for the first frame."""
        if not self.is_ready or not self._page:
            return None
        try:
            return await self._page.screenshot(type="jpeg", quality=SCREENSHOT_QUALITY)
        except Exception as e:
            logger.warning(f"[{self.session_id}] Screenshot error: {e}")
            return None

    async def screenshot_if_changed(self) -> bytes | None:
        """
        Take a screenshot and return it only if the page has visually changed
        since the last call.  Returns None if the frame is identical, so the
        caller can skip the emit entirely.

        Strategy: capture a full-page PNG (lossless, fast hash), compare its
        SHA-1 against the previous frame.  Only if different, encode as JPEG
        for transmission and update the stored hash.
        Using PNG for hashing (not JPEG) avoids false positives from JPEG's
        non-deterministic compression across identical frames.
        """
        if not self.is_ready or not self._page:
            return None
        try:
            # PNG is lossless — same pixels always hash the same
            raw = await self._page.screenshot(type="png")
        except Exception as e:
            logger.warning(f"[{self.session_id}] Screenshot error: {e}")
            return None

        frame_hash = hashlib.sha1(raw).hexdigest()
        if frame_hash == self._last_frame_hash:
            return None   # unchanged — caller should skip emit

        self._last_frame_hash = frame_hash

        # Re-encode as JPEG only when we know we'll actually send it
        try:
            jpeg = await self._page.screenshot(type="jpeg", quality=SCREENSHOT_QUALITY)
            return jpeg
        except Exception as e:
            logger.warning(f"[{self.session_id}] JPEG encode error: {e}")
            return None

    def invalidate_frame_hash(self):
        """Force the next screenshot_if_changed call to emit, e.g. after input."""
        self._last_frame_hash = None

    async def click(self, x: int, y: int) -> dict:
        # Clicks are always allowed — even in readonly mode, so the user can
        # follow links and navigate.  The injected init script handles blocking
        # input fields, paste, and file uploads at the page level.
        try:
            await self._page.mouse.click(x, y)
            await asyncio.sleep(0.3)   # brief wait for JS reactions
            self.current_url = self._page.url
            self.invalidate_frame_hash()
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    async def scroll(self, delta_y: int) -> dict:
        try:
            await self._page.mouse.wheel(0, delta_y)
            self.invalidate_frame_hash()
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    async def type_text(self, text: str) -> dict:
        if self.readonly:
            return {"ok": False, "error": "Read-only session"}
        try:
            await self._page.keyboard.type(text)
            self.invalidate_frame_hash()
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    async def key_press(self, key: str) -> dict:
        if self.readonly:
            return {"ok": False, "error": "Read-only session"}
        try:
            await self._page.keyboard.press(key)
            await asyncio.sleep(0.3)
            self.current_url = self._page.url
            self.invalidate_frame_hash()
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    async def go_back(self) -> dict:
        try:
            await self._page.go_back(wait_until="domcontentloaded", timeout=10000)
            self.current_url = self._page.url
            return {"ok": True, "url": self.current_url}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    async def go_forward(self) -> dict:
        try:
            await self._page.go_forward(wait_until="domcontentloaded", timeout=10000)
            self.current_url = self._page.url
            return {"ok": True, "url": self.current_url}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def get_info(self) -> dict:
        return {
            "session_id": self.session_id,
            "readonly": self.readonly,
            "current_url": self.current_url,
            "is_ready": self.is_ready,
        }
