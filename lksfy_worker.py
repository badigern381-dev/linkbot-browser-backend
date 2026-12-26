"""Headless-Chromium worker for direct lksfy.com alias pages.

Usage: python3 lksfy_worker.py <url> <output-json>
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

from playwright.sync_api import sync_playwright

MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)
REFERRER = "https://mahitiplus.com/"
MAX_SECONDS = max(20.0, float(os.environ.get("LINKBOT_WORKER_TIMEOUT", "165") or 165))
TELEGRAM_HOSTS = {"t.me", "telegram.me", "www.telegram.me"}
# Ad walls / farm pages that lksfy can bounce through before the real link.
INTERMEDIATE_HOSTS = {
    "lksfy.com",
    "raptortools.net",
    "google.com",
    "google.co.in",
    "googleusercontent.com",
    "gstatic.com",
    "googleapis.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "doubleclick.net",
    "cloudflare.com",
    "recaptcha.net",
    "hcaptcha.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "whatsapp.com",
    "adskeeper.com",
    "mgid.com",
    "monetag.com",
    "propellerads.com",
    "popads.net",
    "onclckds.com",
    "quge5.com",
    "grandyojna.com",
    "lotterysambadchecker.com",
    "yojanablog.in",
    "blog.aiweave.site",
    "recruitmentaim.in",
    "mahitiplus.com",
    "pipefitter.in",
    "apnahirework.com",
}


def _in_hosts(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _chromium_executable() -> str | None:
    for name in ("chromium-browser", "chromium", "google-chrome"):
        exe = shutil.which(name)
        if exe:
            return exe
    # Normal Playwright installs (e.g. Docker) use their bundled Chromium.
    return None


def _proxy_config(raw: str) -> dict[str, str] | None:
    raw = raw.strip()
    if not raw:
        return None
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    if not parsed.hostname:
        return None
    scheme = parsed.scheme if parsed.scheme in ("http", "https", "socks5") else "http"
    port = parsed.port or (443 if scheme == "https" else 80)
    config = {"server": f"{scheme}://{parsed.hostname}:{port}"}
    if parsed.username:
        config["username"] = unquote(parsed.username)
    if parsed.password:
        config["password"] = unquote(parsed.password)
    return config


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        raise SystemExit("usage: lksfy_worker.py <url> <output-json>")
    url = argv[1]
    out = argv[2]
    started = time.monotonic()

    with sync_playwright() as pw:
        exe = _chromium_executable()
        launch_kwargs: dict = dict(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-blink-features=AutomationControlled",
                "--lang=en-US",
            ],
        )
        if exe:
            launch_kwargs["executable_path"] = exe
        proxy = _proxy_config(os.environ.get("LINKBOT_WORKER_PROXY", ""))
        if proxy:
            launch_kwargs["proxy"] = proxy
        browser = pw.chromium.launch(**launch_kwargs)
        try:
            context = browser.new_context(
                user_agent=MOBILE_UA,
                extra_http_headers={"Referer": REFERRER},
                viewport={"width": 412, "height": 915},
            )
            page = context.new_page()

            def remaining_ms(reserve: float = 12.0) -> int:
                left = MAX_SECONDS - (time.monotonic() - started) - reserve
                return max(2000, int(left * 1000))

            page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=min(45000, remaining_ms()),
            )

            page.wait_for_function(
                "() => { try { return typeof onTurnstileCompleted !== 'undefined' && onTurnstileCompleted === true; } catch (e) { return false; } }",
                timeout=min(90000, remaining_ms()),
            )
            try:
                page.wait_for_selector("#get-link", timeout=min(15000, remaining_ms()))
                page.click("#get-link")
            except Exception:
                pass

            deadline = started + MAX_SECONDS
            candidate_url = ""
            candidate_since = 0.0
            while time.monotonic() < deadline:
                try:
                    current_url = page.url
                    host = (urlparse(current_url).hostname or "").lower()
                    if not current_url.startswith(("http://", "https://")):
                        candidate_url = ""
                    elif host in TELEGRAM_HOSTS:
                        break
                    elif _in_hosts(host, INTERMEDIATE_HOSTS):
                        # Still on lksfy or bouncing through an ad wall.
                        candidate_url = ""
                    elif current_url != candidate_url:
                        candidate_url = current_url
                        candidate_since = time.monotonic()
                    elif time.monotonic() - candidate_since >= 3.0:
                        # Non-Telegram destination (file host, Koyeb /telegram
                        # page, ...) that stayed stable on the final page.
                        break
                except Exception:
                    pass
                page.wait_for_timeout(350)

            try:
                final_url = page.url
            except Exception:
                final_url = ""
            final_host = (urlparse(final_url).hostname or "").lower()
            if (
                not final_url.startswith(("http://", "https://"))
                or _in_hosts(final_host, INTERMEDIATE_HOSTS)
            ):
                raise RuntimeError(
                    f"expected destination after lksfy, got {final_url}"
                )

            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps({"url": final_url}))
        finally:
            browser.close()


if __name__ == "__main__":
    main(sys.argv)
