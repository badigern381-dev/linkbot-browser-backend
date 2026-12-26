"""Headless-Chromium worker for nowshort.com / liteshort.com aliases.

The nowshort chain is a WordPress safelink loop that finally lands on
``https://open.nowshort.com/<alias>`` ("YOUR LINK IS ALMOST READY").  That
page embeds the real destination in ``<a id="redirectLink" href="...">``
before the ad button is clicked, so the worker walks the chain like a human
and reads that href instead of clicking the ad.

Usage: python3 nowshort_worker.py <url> <output-json>
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

from playwright.sync_api import sync_playwright

try:  # free Turnstile click helper (optional)
    from captcha_solver import click_turnstile
except Exception:  # noqa: BLE001
    click_turnstile = None  # type: ignore[assignment]

MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)
# A Linux/X11 desktop Chrome UA matches the platform Chromium reports on the
# phone/Docker; Cloudflare's managed challenge auto-passes far more often.
DESKTOP_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
)


def _desktop_requested() -> bool:
    return (os.environ.get("LINKBOT_WORKER_UA") or "").strip().lower() in (
        "desktop",
        "chrome",
    )

MAX_SECONDS = max(20.0, float(os.environ.get("LINKBOT_WORKER_TIMEOUT", "335") or 335))

_BLOCKED_HOSTS = (
    "nowshort.com",
    "liteshort.com",
    "grandyojna.com",
    "lotterysambadchecker.com",
    "yojanablog.in",
    "pipefitter.in",
    "apnahirework.com",
    "ey43.com",
    "google.com",
    "google.co.in",
    "googleusercontent.com",
    "gstatic.com",
    "cloudflare.com",
    "cloudflareinsights.com",
    "challenges.cloudflare.com",
    "recaptcha.net",
    "doubleclick.net",
)


def _chromium_executable() -> str:
    for name in ("chromium-browser", "chromium", "google-chrome"):
        exe = shutil.which(name)
        if exe:
            return exe
    # Normal Playwright installs (e.g. Docker) use their bundled Chromium.
    try:
        with sync_playwright() as pw:
            bundled = pw.chromium.executable_path
            if bundled and os.path.exists(bundled):
                return bundled
    except Exception:  # noqa: BLE001 - fall through to the clear error below
        pass
    raise RuntimeError("Chromium not found")


def _mobile_user_agent(exe: str) -> str:
    """Keep the mobile UA in step with the installed Chromium build."""
    try:
        result = subprocess.run(
            [exe, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        match = re.search(
            r"(?:Chromium|Chrome)\s+(\d+(?:\.\d+){1,3})",
            result.stdout + result.stderr,
        )
        if result.returncode == 0 and match:
            return re.sub(r"Chrome/[0-9.]+", f"Chrome/{match.group(1)}", MOBILE_UA)
    except (OSError, subprocess.SubprocessError):
        pass
    return MOBILE_UA


def _proxy_config(raw: str) -> dict[str, str] | None:
    """Translate the resolver's proxy URL to Playwright's launch format."""
    raw = raw.strip()
    if not raw:
        return None
    try:
        parsed = urlparse(raw if "://" in raw else f"http://{raw}")
        if not parsed.hostname:
            return None
        scheme = parsed.scheme if parsed.scheme in ("http", "https", "socks5") else "http"
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    config = {"server": f"{scheme}://{parsed.hostname}:{port}"}
    if parsed.username:
        config["username"] = unquote(parsed.username)
    if parsed.password:
        config["password"] = unquote(parsed.password)
    return config


def _is_telegram(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in ("t.me", "telegram.me", "www.telegram.me")


def _is_destination(url: str) -> bool:
    """Real destination: Telegram or a file host, never a farm/ad wrapper."""
    if not url:
        return False
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if _is_telegram(url):
        return True
    for blocked in _BLOCKED_HOSTS:
        if host == blocked or host.endswith("." + blocked):
            return False
    return True


PAGE_STATE_JS = """
() => {
  const vis = el => !!el && getComputedStyle(el).display !== 'none' && el.offsetParent !== null;
  const rtg = document.getElementById('rtg');
  const gl = document.getElementById('getlink');
  const snp = document.getElementById('rtg-snp2');
  const ql = document.getElementById('quick-link');
  const rl = document.getElementById('redirectLink');
  const anchor = snp ? snp.closest('a') : null;
  return {
    url: location.href,
    title: document.title,
    rtg: rtg ? rtg.action : null,
    gl: vis(gl),
    snp: vis(snp),
    anchor: anchor ? anchor.href : null,
    ql: ql ? ql.action : null,
    redirectHref: rl ? rl.href : null,
    cf: !!document.querySelector('iframe[src*="challenges"]'),
  };
}
"""


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        raise SystemExit("usage: nowshort_worker.py <url> <output-json>")
    url = argv[1]
    out = argv[2]
    started = time.monotonic()

    exe = _chromium_executable()
    try:
        with sync_playwright() as pw:
            launch: dict = {
                "headless": True,
                "args": [
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-blink-features=AutomationControlled",
                    "--lang=en-US",
                ],
            }
            if exe:
                launch["executable_path"] = exe
            proxy = _proxy_config(os.getenv("LINKBOT_WORKER_PROXY", ""))
            if proxy:
                launch["proxy"] = proxy
            browser = pw.chromium.launch(**launch)
            if _desktop_requested():
                context = browser.new_context(
                    user_agent=DESKTOP_UA,
                    viewport={"width": 1365, "height": 900},
                    locale="en-US",
                    timezone_id="Asia/Kolkata",
                )
            else:
                context = browser.new_context(
                    user_agent=_mobile_user_agent(exe),
                    viewport={"width": 412, "height": 915},
                    is_mobile=True,
                    has_touch=True,
                    locale="en-US",
                )
            page = context.new_page()
            page.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>false});")
            page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=min(
                    45000,
                    max(3000, int((MAX_SECONDS - (time.monotonic() - started)) * 1000)),
                ),
            )

            last_action: dict[tuple[str, str], float] = {}
            cf_ticks = 0
            final: str | None = None

            def ready(key: tuple[str, str], cooldown: float) -> bool:
                if time.monotonic() - last_action.get(key, -1e9) >= cooldown:
                    last_action[key] = time.monotonic()
                    return True
                return False

            debug = os.environ.get("NOWSHORT_DEBUG") == "1"
            ticks = 0
            while time.monotonic() - started < MAX_SECONDS:
                page.wait_for_timeout(350)
                ticks += 1

                for pg in context.pages:
                    if _is_telegram(pg.url):
                        final = pg.url
                        break
                    try:
                        href = pg.evaluate(
                            "() => { const r = document.querySelector('#redirectLink');"
                            " return r ? r.href : null; }"
                        )
                    except Exception:
                        href = None
                    if isinstance(href, str) and _is_telegram(href):
                        final = href
                        break
                if final:
                    break

                try:
                    info = page.evaluate(PAGE_STATE_JS)
                except Exception:  # navigation raced the evaluate
                    continue
                if not isinstance(info, dict):
                    continue

                current = str(info.get("url") or page.url)
                redirect = info.get("redirectHref")
                if redirect and _is_destination(redirect):
                    final = redirect
                    break
                if redirect:
                    host = (urlparse(redirect).hostname or "").lower()
                    is_shortener = (
                        host == "nowshort.com"
                        or host.endswith(".nowshort.com")
                        or host == "liteshort.com"
                        or host.endswith(".liteshort.com")
                    )
                    if is_shortener and ready((current, "redirect"), 6):
                        try:
                            page.goto(
                                redirect,
                                wait_until="domcontentloaded",
                                timeout=min(
                                    45000,
                                    max(
                                        3000,
                                        int(
                                            (
                                                MAX_SECONDS
                                                - (time.monotonic() - started)
                                            )
                                            * 1000
                                        ),
                                    ),
                                ),
                            )
                        except Exception:
                            pass
                        continue

                title = info.get("title") or ""
                if debug and (ticks % 6 == 0 or info.get("redirectHref")):
                    print(
                        f"t={time.monotonic()-started:5.1f}s url={current[:110]} title={title[:30]} "
                        f"rtg={bool(info.get('rtg'))} gl={info.get('gl')} snp={info.get('snp')} "
                        f"ql={bool(info.get('ql'))} redirect={str(redirect)[:80]} cf={info.get('cf')}",
                        file=sys.stderr,
                        flush=True,
                    )

                if title.startswith("Just a moment") or info.get("cf"):
                    cf_ticks += 1
                    if cf_ticks % 8 == 0:
                        for x, y in ((60, 352), (30, 352), (40, 400), (80, 350)):
                            try:
                                page.mouse.move(x, y, steps=3)
                                page.mouse.click(x, y)
                                page.wait_for_timeout(150)
                            except Exception:
                                pass
                        if click_turnstile is not None:
                            try:
                                click_turnstile(page, debug=debug)
                            except Exception:
                                pass
                        try:
                            for frame in page.frames:
                                if "challenges.cloudflare.com" in (frame.url or ""):
                                    box = frame.locator(
                                        "input[type=checkbox], label"
                                    ).first
                                    box.click(timeout=1200)
                                    break
                        except Exception:
                            pass
                    if cf_ticks >= 90 and cf_ticks % 90 == 0:
                        # A long-stuck interstitial sometimes clears on reload.
                        try:
                            page.reload(
                                wait_until="domcontentloaded", timeout=30000
                            )
                        except Exception:
                            pass
                    continue
                cf_ticks = 0

                try:
                    if info.get("ql") and ready((current, "ql"), 30):
                        page.evaluate(
                            "() => document.getElementById('quick-link').submit()"
                        )
                    elif info.get("rtg") and ready((current, "rtg"), 8):
                        page.evaluate("() => document.getElementById('rtg').submit()")
                    elif info.get("gl") and ready((current, "gl"), 15):
                        page.evaluate("() => document.getElementById('getlink').click()")
                    elif info.get("snp") and info.get("anchor") and ready(
                        (current, "snp"), 15
                    ):
                        page.evaluate(
                            "() => { const s = document.getElementById('rtg-snp2');"
                            " const a = s.closest('a'); if (a) a.click(); }"
                        )
                except Exception:  # navigation raced the action
                    continue

            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps({"url": final or ""}))
            if not final:
                raise SystemExit("nowshort destination not found")
    finally:
        try:
            browser.close()
        except Exception:
            pass


if __name__ == "__main__":
    main(sys.argv)
