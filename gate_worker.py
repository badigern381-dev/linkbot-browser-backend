"""Generic headless-Chromium fallback for gates that plain HTTP cannot solve.

The worker opens the gate in a real Chromium, lets Cloudflare / Turnstile and
countdown scripts run, clicks the site's own continue / get-link button, and
returns the first real destination URL it reaches (Telegram or another host).

Usage:  python3 gate_worker.py <url> <output-json>

Environment:
  LINKBOT_WORKER_PROXY    optional HTTP/SOCKS proxy for the browser
  LINKBOT_WORKER_TIMEOUT  seconds to keep trying (default 85)
  LINKBOT_WORKER_REFERER  optional Referer header for the first navigation
  LINKBOT_WORKER_PREVISIT optional URL to open first (e.g. the shortener alias
                          page) so the session cookies are set before the gate
  LINKBOT_WORKER_COOKIES JSON list of {name,value,domain,path} cookies to seed
                          the browser context (e.g. from the HTTP chain walk)
  GATE_WORKER_DEBUG=1     print page state to stderr
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import html as htmllib
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse

from playwright.sync_api import sync_playwright

import browser_env as _benv

try:  # free CAPTCHA helpers (optional; worker still runs without them)
    from captcha_solver import (
        click_turnstile,
        recaptcha_blocked,
        solve_recaptcha_audio,
    )
except Exception:  # noqa: BLE001
    click_turnstile = None  # type: ignore[assignment]
    solve_recaptcha_audio = None  # type: ignore[assignment]

    def recaptcha_blocked(page) -> bool:  # type: ignore[misc]
        return False

MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)
# Turnstile checks that the UA platform matches navigator.platform.  This
# must stay a Linux/X11 Chrome UA: a Windows UA on Linux Chromium is flagged
# as automation and Turnstile never issues a token.
DESKTOP_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)


def _worker_user_agent() -> str:
    """UA for the spawned Chromium.

    Some Turnstile-protected gateways (e.g. LuxeGuard's Android intent
    redirect) only issue a token when the page is opened with a desktop
    Chrome UA.  ``LINKBOT_WORKER_UA=desktop`` opts in per worker.
    """
    mode = (os.environ.get("LINKBOT_WORKER_UA") or "mobile").strip().lower()
    return DESKTOP_UA if mode in ("desktop", "chrome") else MOBILE_UA
MAX_SECONDS = max(20.0, float(os.environ.get("LINKBOT_WORKER_TIMEOUT", "85") or 85))
TELEGRAM_HOSTS = {"t.me", "telegram.me", "www.telegram.me"}
VIPSHORT_HOSTS = {"vipshort.in"}

#: ad / analytics / challenge hosts that are never a real destination
IGNORED_HOSTS = {
    "google.com",
    "google.co.in",
    "googleusercontent.com",
    "gstatic.com",
    "googleapis.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "doubleclick.net",
    "recaptcha.net",
    "hcaptcha.com",
    "cloudflare.com",
    "cloudflareinsights.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "whatsapp.com",
    "wa.me",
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
    "pipefitter.in",
    "apnahirework.com",
}
ASSET_EXTS = {
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map",
}

PAGE_STATE_JS = r"""
() => {
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.display !== 'none'
      && s.visibility !== 'hidden' && s.opacity !== '0';
  };
  const txt = el => (el.innerText || el.value || el.getAttribute('aria-label') || '')
    .trim().replace(/\s+/g, ' ').slice(0, 80);
  const q = sel => document.querySelector(sel);
  const iframe = q('iframe[src*="challenges.cloudflare.com"]');
  const aroTs = q('#aro-ts');
  const tsBox = q('.cf-turnstile');
  const widget = iframe || aroTs || tsBox;
  let rect = null;
  if (widget) {
    const r = widget.getBoundingClientRect();
    if (r.width > 0 && r.height > 0) {
      rect = {x: r.x, y: r.y, width: r.width, height: r.height};
    }
  }
  const token = q('input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"]');
  const rcFrame = q('iframe[src*="recaptcha"]');
  const rcBox = q('.g-recaptcha') || rcFrame;
  const rcForm = q('form[action*="/verify"]');
  const submitBtn = q('button[type=submit], input[type=submit]');
  const form = q('#go-link') || q('#verifyForm') || rcForm
    || (rcBox && rcBox.closest ? rcBox.closest('form') : null)
    || (submitBtn && submitBtn.closest ? submitBtn.closest('form') : null)
    || (tsBox && tsBox.closest ? tsBox.closest('form') : null);
  const htmlNow = document.documentElement ? document.documentElement.innerHTML : '';
  const bodyText = document.body ? (document.body.innerText || '').slice(0, 600) : '';
  const titleText = document.title || '';
  const cfManaged = /just a moment|performing security verification|security service to protect against malicious bots/i.test(titleText + ' ' + bodyText);
  const aroGate = !!q('#aro-ts')
    || /arolinks_sec_token|aroGoWhenVerified/.test(htmlNow);
  const adHijack = /var\s+adUrl\s*=\s*["']https?:\/\//i.test(htmlNow)
    || /window\.location\.href\s*=\s*adUrl/.test(htmlNow);
  const buttons = [];
  const seen = new Set();
  const sels = [
    '#go-link button', '#go-link input[type=submit]', '#btn-main', '#getlink',
    '#get-link', '#btn6', '#continue', '#submit', '#proceed', '#unlock',
    '#generate', '.get-link', 'button[type=submit]', 'input[type=submit]'
  ];
  for (const sel of sels) {
    for (const el of document.querySelectorAll(sel)) {
      if (seen.has(el) || !vis(el)) continue;
      seen.add(el);
      buttons.push({
        sel: sel, text: txt(el),
        disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true'
      });
    }
  }
  const textRe = /^(get link|get download link|continue|proceed|generate link|unlock|click here|skip ad|verify|download)$/i;
  for (const el of document.querySelectorAll('button, a.btn, a.button, input[type=submit]')) {
    if (seen.has(el) || !vis(el)) continue;
    const t = txt(el);
    if (textRe.test(t)) {
      seen.add(el);
      buttons.push({sel: 'text:' + t, text: t, disabled: !!el.disabled});
    }
  }
  const redirect = q('#redirectLink');
  const capImg = q('img[src*="captcha" i], img[id*="captcha" i], img[class*="captcha" i], img[src*="securimage" i], img[alt*="captcha" i]');
  const capInp = q('input[name*="captcha" i]:not([type=hidden]), input[id*="captcha" i]:not([type=hidden]), input[name="adcopy_response"], input[name*="code" i][type=text]');
  const rcToken = q('textarea[name="g-recaptcha-response"], textarea#g-recaptcha-response');
  let rcResp = '';
  try {
    if (window.grecaptcha && typeof window.grecaptcha.getResponse === 'function') {
      rcResp = window.grecaptcha.getResponse() || '';
    }
  } catch (e) {}
  const gl = q('#get-link') || q('a.get-link');
  let getLinkRect = null, getLinkHref = null, getLinkDisabled = null;
  if (gl) {
    const gr = gl.getBoundingClientRect();
    if (gr.width > 0 && gr.height > 0) {
      getLinkRect = {x: gr.x, y: gr.y, width: gr.width, height: gr.height};
    }
    const cls = String(gl.className || '').split(/\s+/);
    getLinkDisabled = !!gl.disabled
      || gl.getAttribute('aria-disabled') === 'true'
      || cls.includes('disabled');
    const href = (gl.getAttribute('href') || '').trim();
    if (href && !/^javascript:/i.test(href) && !href.startsWith('#')) {
      getLinkHref = gl.href || href;
    }
  }
  return {
    captcha: !!(capImg && capInp),
    captchaFilled: capInp ? capInp.value.trim().length > 0 : false,
    recaptcha: !!(rcBox || rcFrame || q('.g-recaptcha')),
    recaptchaSolved: (rcToken ? rcToken.value.trim().length > 0 : false) || rcResp.length > 0,
    rcForm: !!(rcBox || rcForm),
    url: location.href,
    title: document.title || '',
    readyState: document.readyState,
    text: bodyText,
    goForm: !!form,
    goFormId: form ? (form.id || '') : '',
    verifyForm: !!(form && (form.id === 'verifyForm' || form.querySelector('.cf-turnstile') || form.querySelector('.g-recaptcha') || /\/verify/.test(form.getAttribute('action') || ''))),
    aroGate: aroGate,
    adHijack: adHijack,
    token: token ? token.value : '',
    turnstile: !!q('.cf-turnstile') || !!iframe || !!aroTs,
    turnstileRect: rect,
    challenge: !!q('#challenge-form, #cf-challenge-running, iframe[src*="challenges.cloudflare.com"]') || cfManaged,
    cfManaged: cfManaged,
    rtg: !!q('#rtg'),
    quick: !!q('#quick-link'),
    getlink: !!q('#getlink'),
    getLinkBtn: !!q('#get-link'),
    getLinkHref: getLinkHref,
    getLinkRect: getLinkRect,
    getLinkDisabled: getLinkDisabled,
    snp: !!q('#rtg-snp2'),
    redirectHref: redirect ? redirect.href : null,
    buttons: buttons,
    tooEarly: /too early/i.test(document.title || ''),
  };
}
"""

CLICK_JS = r"""
() => {
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.display !== 'none'
      && s.visibility !== 'hidden' && s.opacity !== '0';
  };
  const txt = el => (el.innerText || el.value || el.getAttribute('aria-label') || '')
    .trim().replace(/\s+/g, ' ').slice(0, 80);
  // An anchor with href "#"/javascript is not a link yet: clicking it only
  // triggers the page's ad handler and loses the gate.
  const liveLink = el => {
    if (!el || el.tagName !== 'A') return true;
    const href = (el.getAttribute('href') || '').trim();
    return href && href !== '#' && !/^javascript:/i.test(href);
  };
  const sels = [
    '#go-link button', '#go-link input[type=submit]', '#btn-main', '#getlink',
    '#get-link', '#btn6', '#continue', '#submit', '#proceed', '#unlock',
    '#generate', '.get-link', '#rtg-snp2', 'button[type=submit]',
    'input[type=submit]'
  ];
  for (const sel of sels) {
    for (const el of document.querySelectorAll(sel)) {
      if (vis(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true' && liveLink(el)) {
        el.click();
        return sel;
      }
    }
  }
  const textRe = /^(get link|get download link|continue|proceed|generate link|unlock|click here|skip ad|verify|download)$/i;
  for (const el of document.querySelectorAll('button, a.btn, a.button, input[type=submit]')) {
    if (!vis(el) || el.disabled || !liveLink(el)) continue;
    const t = txt(el);
    if (textRe.test(t)) {
      el.click();
      return 'text:' + t;
    }
  }
  return null;
}
"""


def _chromium_executable() -> str | None:
    """System Chromium, explicit env override, or Playwright's bundled one."""
    return _benv.chromium_executable()


def _available_memory_mb() -> float | None:
    """Cgroup-aware available memory in MB (for the worker's own guard)."""
    _total, available = _benv.memory_info_mb()
    return available


def _cdp_enabled() -> bool:
    """Plain-Chromium CDP mode: the only setup where Turnstile issues tokens.

    Playwright's own launch leaves ``navigator.webdriver`` true and adds
    automation switches, which Turnstile detects.  Launching Chromium as a
    normal process and connecting over CDP gives a clean browser.
    """
    if os.environ.get("LINKBOT_WORKER_CDP", "").strip().lower() in ("0", "false", "no"):
        return False
    return bool(os.environ.get("DISPLAY", "").strip()) and bool(_chromium_executable())


def _free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _cdp_launch(
    pw, exe: str, *, ua: str | None, proxy: dict[str, str] | None, viewport: dict[str, int] | None = None
):
    """Start a plain Chromium and connect to it over CDP.

    Returns ``(browser, process, profile_dir)``; the caller closes the browser
    and terminates the process.
    """
    import json as _json
    import urllib.request

    port = _free_port()
    profile = Path(tempfile.mkdtemp(prefix="linkbot-cdp-"))
    size = viewport or {"width": 1365, "height": 900}
    args = [
        exe,
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        f"--window-size={size.get('width', 1365)},{size.get('height', 900)}",
        "--lang=en-US",
    ]
    # Render free (512 MB / 0.1 CPU) and other small hosts: trim caches and
    # background services so Chromium fits next to the bot process.  These
    # flags are Turnstile-safe (no GPU/JS-heap/renderer-process changes).
    args.extend(_benv.chromium_memory_flags())
    if ua:
        args.append(f"--user-agent={ua}")
    if proxy:
        server = proxy.get("server", "")
        if server and not proxy.get("username"):
            args.append(f"--proxy-server={server}")
        elif server:
            # Chromium only takes proxy credentials through an extension;
            # fall back to Playwright's launcher in that case.
            raise RuntimeError("authenticated proxy needs Playwright mode")
    args.append("about:blank")
    proc = subprocess.Popen(
        args,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        endpoint = f"http://127.0.0.1:{port}"
        for _ in range(80):
            try:
                with urllib.request.urlopen(endpoint + "/json/version", timeout=1) as resp:
                    _json.loads(resp.read().decode() or "{}")
                break
            except Exception:
                if proc.poll() is not None:
                    raise RuntimeError("chromium exited before CDP was ready")
                time.sleep(0.25)
        else:
            raise RuntimeError("chromium CDP endpoint did not come up")
        browser = pw.chromium.connect_over_cdp(endpoint)
        return browser, proc, profile
    except BaseException:
        try:
            os.killpg(os.getpgid(proc.pid), 9)
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(profile, ignore_errors=True)
        raise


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


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _in_hosts(host: str, domains) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _destination(start_url: str, url: str) -> bool:
    """True when *url* looks like a real destination, not another gate."""
    if not url.startswith(("http://", "https://")):
        return False
    host = _host(url)
    if not host:
        return False
    if host in TELEGRAM_HOSTS:
        return True
    # link./m./www.vipshort.in are all gate stages, never the destination.
    if _in_hosts(host, VIPSHORT_HOSTS):
        return False
    if host == _host(start_url):
        return False
    if any(host == blocked or host.endswith("." + blocked) for blocked in IGNORED_HOSTS):
        return False
    suffix = Path(urlparse(url).path).suffix.lower()
    return suffix not in ASSET_EXTS


_JS_NEXT_RE = re.compile(
    r"""(?:var\s+dest|window\.location\.href|location\.href|"""
    r"""window\.location\.replace|location\.replace)\s*=\s*["']([^"']+)"""
)


def _js_next_url(
    body: str, farm_host: str = "", base_url: str = ""
) -> str | None:
    """Next hop from a WordPress safelink farm's inline JS (e.g. vipshort).

    Farm variants use both absolute and relative ``var dest = "..."`` values
    (shop-style templates use ``/product-detail.php?id=...``), so resolve
    relative targets against the current page URL.
    """
    for match in _JS_NEXT_RE.finditer(body or ""):
        raw = htmllib.unescape(match.group(1)).replace("\\/", "/").strip()
        if not raw:
            continue
        if raw.startswith("//"):
            raw = "https:" + raw
        if not raw.startswith(("http://", "https://")):
            if not base_url or raw.startswith(("#", "javascript:", "data:")):
                continue
            raw = urljoin(base_url, raw)
        if not raw.startswith(("http://", "https://")):
            continue
        if farm_host:
            nxt_host = _host(raw)
            if not (
                nxt_host == farm_host or _in_hosts(nxt_host, VIPSHORT_HOSTS)
            ):
                continue
        return raw
    return None


def _click_cloudflare_frame(page, debug: bool = False) -> bool:
    """Click the Turnstile checkbox inside a Cloudflare managed-challenge page.

    The challenge iframe is often injected into a shadow root, so
    ``document.querySelector('iframe[src*=challenges]')`` in page JS cannot see
    it.  Playwright's frame list can; use the iframe's real bounding box and a
    trusted mouse click at its left checkbox.
    """
    try:
        frames = list(page.frames)
    except Exception:
        return False
    for frame in frames:
        try:
            if "challenges.cloudflare.com" not in (frame.url or ""):
                continue
            element = frame.frame_element()
            box = element.bounding_box()
            if not box or box.get("width", 0) <= 0 or box.get("height", 0) <= 0:
                continue
            x = float(box["x"]) + min(22.0, float(box["width"]) / 2.0)
            y = float(box["y"]) + float(box["height"]) / 2.0
            if debug:
                print(
                    f"cf frame click x={x:.0f} y={y:.0f} "
                    f"box={box.get('width', 0):.0f}x{box.get('height', 0):.0f}",
                    file=sys.stderr,
                    flush=True,
                )
            page.mouse.move(x - 40.0, y - 15.0, steps=4)
            page.wait_for_timeout(120)
            page.mouse.move(x, y, steps=6)
            page.wait_for_timeout(120)
            page.mouse.click(x, y)
            return True
        except Exception:
            continue
    return False


CAPTCHA_IMG_SEL = (
    'img[src*="captcha" i], img[id*="captcha" i], img[class*="captcha" i], '
    'img[src*="securimage" i], img[alt*="captcha" i], img[src*="rand" i]'
)
CAPTCHA_INPUT_SEL = (
    'input[name*="captcha" i]:not([type=hidden]), input[id*="captcha" i]:not([type=hidden]), '
    'input[name="adcopy_response"], input[name*="code" i][type=text]'
)


def _tess(path: str) -> str:
    out = subprocess.run(
        [
            "tesseract",
            path,
            "stdout",
            "--psm",
            "7",
            "-c",
            "tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    ).stdout
    return "".join(ch for ch in out.upper() if ch.isalnum())[:8]


def _preprocess_captcha(path: str) -> str:
    """Upscale + threshold the image when Pillow is available (better OCR)."""
    try:
        from PIL import Image  # noqa: PLC0415 - optional dependency
    except ImportError:
        return path
    try:
        img = Image.open(path).convert("L")
        w, h = img.size
        img = img.resize((w * 4, h * 4), Image.LANCZOS)
        img = img.point(lambda px: 0 if px < 140 else 255)
        out = path + ".prep.png"
        img.save(out)
        return out
    except Exception:  # noqa: BLE001 - fall back to the raw screenshot
        return path


def _ocr_captcha(page) -> str | None:
    """Read a simple image CAPTCHA with tesseract and fill its input box."""
    if not shutil.which("tesseract"):
        return None
    try:
        img = page.query_selector(CAPTCHA_IMG_SEL)
        inp = page.query_selector(CAPTCHA_INPUT_SEL)
        if not img or not inp or not inp.is_visible():
            return None
        png = img.screenshot()
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            fh.write(png)
            path = fh.name
        try:
            text = _tess(path)
            if len(text) < 5:
                prepared = _preprocess_captcha(path)
                if prepared != path:
                    alt = _tess(prepared)
                    if len(alt) > len(text):
                        text = alt
        finally:
            for tmp in (path, path + ".prep.png"):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        if len(text) < 3:
            return None
        inp.fill(text)
        return text
    except Exception:  # noqa: BLE001 - best effort only
        return None


def _write_output(
    path: Path, final: str | None, mem: dict[str, object] | None = None
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, object] = {"url": final or ""}
    if mem:
        payload["mem"] = mem
    path.write_text(json.dumps(payload), encoding="utf-8")


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        raise SystemExit("usage: gate_worker.py <url> <output-json>")
    url, out = argv[1], Path(argv[2])
    start = time.monotonic()
    proxy = _proxy_config(os.environ.get("LINKBOT_WORKER_PROXY", ""))
    debug = os.environ.get("GATE_WORKER_DEBUG") == "1"

    # Headed Chromium under Xvfb is required for Turnstile: headless Chrome
    # is a detection tell and Turnstile never issues a token in it.
    launch_kwargs: dict = dict(
        headless=not os.environ.get("DISPLAY", "").strip(),
        args=[
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--disable-background-networking",
            "--disable-extensions",
            "--mute-audio",
            "--no-first-run",
            "--lang=en-US",
            *_benv.chromium_memory_flags(),
        ],
    )
    exe = _chromium_executable()
    if exe:
        launch_kwargs["executable_path"] = exe
    if proxy:
        launch_kwargs["proxy"] = proxy

    ua = _worker_user_agent()
    desktop_ua = ua is DESKTOP_UA
    viewport = (
        {"width": 1365, "height": 900}
        if desktop_ua
        else {"width": 412, "height": 915}
    )

    with sync_playwright() as pw:
        cdp_proc = None
        cdp_profile = None
        browser = None
        if _cdp_enabled():
            try:
                # In CDP desktop mode keep Chromium's own UA/client hints: a
                # hand-written UA string mismatches Sec-CH-UA and Turnstile
                # refuses to issue a token.
                browser, cdp_proc, cdp_profile = _cdp_launch(
                    pw,
                    exe or "",
                    ua=(None if desktop_ua else ua),
                    proxy=proxy,
                    viewport=viewport,
                )
            except Exception as exc:  # noqa: BLE001 - fall back to Playwright
                if debug:
                    print(f"cdp launch failed: {exc}", file=sys.stderr, flush=True)
                browser = None
        try:
            if browser is not None:
                # CDP mode: reuse the plain browser's own context (real UA,
                # real window, navigator.webdriver false, no automation flags).
                context = (
                    browser.contexts[0] if browser.contexts else browser.new_context()
                )
                page = context.new_page()
            else:
                browser = pw.chromium.launch(**launch_kwargs)
                context = browser.new_context(
                    user_agent=ua,
                    viewport=viewport,
                    locale="en-US",
                    timezone_id="Asia/Kolkata",
                    ignore_https_errors=True,
                )
                page = context.new_page()
                # Keep the init script minimal: overriding navigator.plugins or
                # injecting window.chrome.runtime is itself a headless tell that
                # makes Turnstile refuse to issue a token.
                page.add_init_script(
                    "Object.defineProperty(navigator,'webdriver',{get:()=>false});"
                )
            # Seed session cookies captured by an HTTP chain walk (vplink.in
            # alias/ref/gt_uc + pipefitter stage cookies) before opening the
            # gate; without them the gate URL only shows the landing page.
            raw_cookies = (os.environ.get("LINKBOT_WORKER_COOKIES") or "").strip()
            if raw_cookies:
                try:
                    seed = json.loads(raw_cookies)
                    clean = []
                    if isinstance(seed, list):
                        for item in seed:
                            if not isinstance(item, dict):
                                continue
                            name = str(item.get("name") or "")
                            domain = str(item.get("domain") or "")
                            if not name or not domain:
                                continue
                            clean.append(
                                {
                                    "name": name,
                                    "value": str(item.get("value") or ""),
                                    "domain": domain,
                                    "path": str(item.get("path") or "/"),
                                }
                            )
                    if clean:
                        context.add_cookies(clean)
                        if debug:
                            print(
                                f"seeded {len(clean)} cookies",
                                file=sys.stderr,
                                flush=True,
                            )
                except Exception as exc:  # noqa: BLE001
                    if debug:
                        print(
                            f"cookie seed failed: {exc}",
                            file=sys.stderr,
                            flush=True,
                        )
            # A gate often redirects to Telegram and Telegram may be slow or
            # blocked; remember navigation requests so the destination is not
            # lost if the tab ends on chrome-error://.
            captured: list[str] = []
            json_dest: list[str] = []
            vip_mode = _in_hosts(_host(url), VIPSHORT_HOSTS)
            vip_farm_host = ""
            vip_farm_step = 0

            def _on_request(req) -> None:
                try:
                    if req.is_navigation_request() and _destination(url, req.url):
                        captured.append(req.url)
                except Exception:  # noqa: BLE001 - event listener is best-effort
                    pass

            def _on_response(resp) -> None:
                try:
                    if "/links/go" not in resp.url:
                        return
                    if getattr(resp.request, "method", "") != "POST":
                        return
                    try:
                        data = json.loads(resp.text())
                    except Exception:
                        data = None
                    dest = data.get("url") if isinstance(data, dict) else None
                    if isinstance(dest, str):
                        dest = dest.replace("\\/", "/").strip()
                    if isinstance(dest, str) and _destination(url, dest):
                        json_dest.append(dest)
                        if debug:
                            print(
                                f"/links/go dest={dest[:120]}",
                                file=sys.stderr,
                                flush=True,
                            )
                except Exception:  # noqa: BLE001 - event listener is best-effort
                    pass

            page.on("request", _on_request)
            page.on("response", _on_response)
            initial_referer = (os.environ.get("LINKBOT_WORKER_REFERER") or "").strip()
            previsit = (os.environ.get("LINKBOT_WORKER_PREVISIT") or "").strip()
            if previsit:
                # Some gates (vplink.in) only serve the ?st=N Turnstile page
                # when the session already has the alias page's cookies.
                try:
                    page.goto(previsit, wait_until="domcontentloaded", timeout=30000)
                    page.wait_for_timeout(1800)
                except Exception as exc:  # noqa: BLE001
                    if debug:
                        print(
                            f"previsit failed: {exc}",
                            file=sys.stderr,
                            flush=True,
                        )
            goto_kwargs: dict = {
                "wait_until": "domcontentloaded",
                "timeout": 45000,
            }
            if initial_referer:
                goto_kwargs["referer"] = initial_referer
            try:
                page.goto(url, **goto_kwargs)
            except Exception as exc:  # noqa: BLE001 - still try to inspect
                if debug:
                    print(f"goto failed: {exc}", file=sys.stderr, flush=True)

            last_action: dict[tuple[str, str], float] = {}
            final: str | None = None
            ticks = 0
            last_debug = 0.0
            last_mem_check = 0.0
            last_click_url = ""
            last_click_at = 0.0
            peak_rss = 0.0
            min_avail: float | None = None

            def ready(key: tuple[str, str], cooldown: float) -> bool:
                if time.monotonic() - last_action.get(key, -1e9) >= cooldown:
                    last_action[key] = time.monotonic()
                    return True
                return False

            while time.monotonic() - start < MAX_SECONDS:
                page.wait_for_timeout(500)
                ticks += 1

                # Stay inside Render free's 512 MB: abort the browser cleanly
                # instead of letting the kernel OOM-kill the whole bot.
                now = time.monotonic()
                if now - last_mem_check > 5.0:
                    last_mem_check = now
                    avail = _available_memory_mb()
                    rss = 0.0
                    if cdp_proc is not None and cdp_profile is not None:
                        try:
                            rss = _benv.process_tree_rss_mb(
                                cdp_proc.pid, str(cdp_profile)
                            )
                        except Exception:  # noqa: BLE001
                            rss = 0.0
                    peak_rss = max(peak_rss, rss)
                    if avail is not None:
                        min_avail = (
                            avail if min_avail is None else min(min_avail, avail)
                        )
                    if debug:
                        print(
                            f"MEM available="
                            f"{avail if avail is None else round(avail)}MB "
                            f"chromium={rss:.0f}MB",
                            file=sys.stderr,
                            flush=True,
                        )
                    min_avail_cfg = _benv.chromium_min_avail_mb()
                    max_rss = _benv.chromium_max_rss_mb()
                    if (
                        avail is not None and avail < min_avail_cfg
                    ) or rss > max_rss:
                        if debug:
                            print(
                                f"LOW-MEM abort available="
                                f"{avail if avail is None else round(avail)}MB "
                                f"chromium={rss:.0f}MB",
                                file=sys.stderr,
                                flush=True,
                            )
                        break

                for seen in captured:
                    if _host(seen) in TELEGRAM_HOSTS:
                        final = seen
                        break
                if final:
                    break
                if json_dest:
                    final = json_dest[0]
                    break

                pages = list(context.pages)
                for pg in pages:
                    try:
                        pg_url = pg.url
                    except Exception:
                        continue
                    if _host(pg_url) in TELEGRAM_HOSTS:
                        final = pg_url
                        break
                if final:
                    break

                # Main tab leaving the gate host is the usual successful exit.
                try:
                    current = page.url
                except Exception:
                    current = url
                if not vip_mode and _destination(url, current):
                    final = current
                    break

                # Cloudflare managed challenge: skip the heavy page-state
                # evaluation while the interstitial is up.  The challenge JS
                # is CPU-heavy on the phone, and polling the whole DOM every
                # 500 ms starves it; just wait and click the real frame box.
                try:
                    quick_title = (page.title() or "").lower()
                except Exception:
                    quick_title = ""
                if "just a moment" in quick_title:
                    if ready((current, "cf-managed"), 4.5):
                        try:
                            quick_text = page.evaluate(
                                "() => (document.body && document.body.innerText || '').slice(0, 300)"
                            )
                        except Exception:
                            quick_text = ""
                        low = str(quick_text or "").lower()
                        verifying = (
                            "verifying you are human" in low
                            or "may take a few seconds" in low
                        )
                        if not verifying:
                            _click_cloudflare_frame(page, debug=debug)
                    continue

                try:
                    info = page.evaluate(PAGE_STATE_JS)
                except Exception:
                    continue
                if not isinstance(info, dict):
                    continue

                redirect = info.get("redirectHref")
                if (
                    not vip_mode
                    and isinstance(redirect, str)
                    and _destination(url, redirect)
                ):
                    final = redirect
                    break

                # vplink/AroLinks: once /links/go succeeds, app.js copies the
                # real destination into the now-enabled "Get Link" anchor.
                get_link_href = info.get("getLinkHref")
                if (
                    not vip_mode
                    and isinstance(get_link_href, str)
                    and _destination(url, get_link_href)
                ):
                    final = get_link_href
                    break

                current = str(info.get("url") or current)
                title = str(info.get("title") or "")
                if debug and time.monotonic() - last_debug >= 2.0:
                    last_debug = time.monotonic()
                    print(
                        f"t={time.monotonic()-start:5.1f}s url={current[:100]} "
                        f"title={title[:28]} form={info.get('goForm')} "
                        f"fid={info.get('goFormId')} token={bool(info.get('token'))} "
                        f"ts={info.get('turnstile')} rect={bool(info.get('turnstileRect'))} "
                        f"buttons={[b.get('sel') for b in info.get('buttons') or []]} "
                        f"rc={info.get('recaptcha')}/{info.get('rcForm')} "
                        f"rcS={info.get('recaptchaSolved')} "
                        f"cf={info.get('cfManaged')} "
                        f"text={str(info.get('text') or '')[:90]!r}",
                        file=sys.stderr,
                        flush=True,
                    )

                # Cloudflare managed challenge ("Just a moment..."): the
                # Turnstile iframe sits inside a shadow root, so page JS cannot
                # find it.  Click its real frame box via Playwright instead.
                if info.get("cfManaged"):
                    text_low = str(info.get("text") or "").lower()
                    verifying = (
                        "verifying you are human" in text_low
                        or "may take a few seconds" in text_low
                    )
                    if not verifying and ready((current, "cf-managed"), 4.5):
                        clicked = _click_cloudflare_frame(page, debug=debug)
                        if debug and not clicked:
                            print(
                                "cf frame not ready; waiting",
                                file=sys.stderr,
                                flush=True,
                            )
                    continue

                # vipshort safelink farm chain: after link.vipshort.in's
                # Cloudflare passes it lands on a WordPress farm
                # (e.g. blog.aiweave.site).  The farm's inline JS carries the
                # next article/gate URL while a ``user_step`` cookie advances
                # the chain; skipping the farm's reCAPTCHA entirely.
                if vip_mode:
                    host = _host(current)
                    if not _in_hosts(host, VIPSHORT_HOSTS):
                        if info.get("readyState") in ("interactive", "complete"):
                            try:
                                html_now = page.content()
                            except Exception:
                                html_now = ""
                            nxt = _js_next_url(
                                html_now, farm_host=host, base_url=current
                            )
                            if (
                                nxt
                                and nxt.rstrip("/") != current.rstrip("/")
                                and ready((current, "vip-next"), 2.0)
                            ):
                                nxt_host = _host(nxt)
                                if _in_hosts(nxt_host, VIPSHORT_HOSTS):
                                    if debug:
                                        print(
                                            f"vip farm -> gate {nxt[:120]}",
                                            file=sys.stderr,
                                            flush=True,
                                        )
                                    try:
                                        page.goto(
                                            nxt,
                                            wait_until="domcontentloaded",
                                            timeout=30000,
                                            referer=current,
                                        )
                                    except Exception:
                                        pass
                                else:
                                    if nxt_host != vip_farm_host:
                                        vip_farm_host = nxt_host
                                        vip_farm_step = 0
                                    vip_farm_step += 1
                                    try:
                                        context.add_cookies(
                                            [
                                                {
                                                    "name": "user_step",
                                                    "value": str(vip_farm_step),
                                                    "domain": nxt_host,
                                                    "path": "/",
                                                }
                                            ]
                                        )
                                    except Exception:
                                        pass
                                    if debug:
                                        print(
                                            f"vip farm step={vip_farm_step} -> {nxt[:120]}",
                                            file=sys.stderr,
                                            flush=True,
                                        )
                                    try:
                                        page.goto(
                                            nxt,
                                            wait_until="domcontentloaded",
                                            timeout=30000,
                                            referer=current,
                                        )
                                    except Exception:
                                        pass
                                continue
                        continue

                if info.get("tooEarly"):
                    continue

                # reCAPTCHA v2: solve the audio challenge with free speech
                # recognition, then let the form submit normally.  Never click
                # the site's submit button before the token is present: some
                # gates (PublicBotsHub/Koyeb) permanently invalidate the link
                # on an empty-token POST.
                needs_rc = (
                    info.get("recaptcha") or info.get("rcForm")
                ) and not info.get("recaptchaSolved")
                if needs_rc:
                    if (
                        solve_recaptcha_audio is not None
                        and ready((current, "recaptcha"), 12.0)
                    ):
                        remaining = MAX_SECONDS - (time.monotonic() - start) - 3.0
                        try:
                            solved = solve_recaptcha_audio(
                                page,
                                debug=debug,
                                budget=max(20.0, remaining),
                            )
                        except Exception as exc:  # noqa: BLE001
                            solved = False
                            if debug:
                                print(
                                    f"recaptcha solver error: {exc}",
                                    file=sys.stderr,
                                    flush=True,
                                )
                        if debug:
                            print(
                                f"recaptcha solved={solved}",
                                file=sys.stderr,
                                flush=True,
                            )
                        if solved:
                            page.wait_for_timeout(1500)
                        elif recaptcha_blocked(page):
                            # Google refuses this network ("Try again later /
                            # automated queries").  Repeating the solver every
                            # 12 s just burns the whole worker timeout.
                            if debug:
                                print(
                                    "recaptcha blocked by Google; aborting worker",
                                    file=sys.stderr,
                                    flush=True,
                                )
                            break
                    continue

                # Turnstile / Cloudflare widget: click its checkbox area.
                # Some sites auto-solve in a desktop UA, but LuxeGuard shows an
                # interactive "Verify you are human" checkbox even on desktop;
                # give auto-solve ~4s, then click the checkbox (x + 32).
                rect = info.get("turnstileRect")
                ts_auto_wait = 12.0 if info.get("verifyForm") else 4.0
                ts_delay_ok = not desktop_ua or time.monotonic() - start > ts_auto_wait
                if (
                    not info.get("token")
                    # LuxeGuard-style verify forms and vplink/AroShield gates
                    # auto-solve Turnstile in a clean CDP browser after ~40s;
                    # clicking the widget can push them into a failed
                    # interactive mode (and vplink answers with a decoy #).
                    and not info.get("verifyForm")
                    and not info.get("aroGate")
                    and ts_delay_ok
                    and isinstance(rect, dict)
                    and ready(
                        (current, "turnstile"),
                        8.0 if desktop_ua else 5.0,
                    )
                ):
                    try:
                        x = float(rect.get("x", 0)) + 32.0
                        y = float(rect.get("y", 0)) + float(rect.get("height", 40)) / 2
                        page.mouse.move(x, y, steps=3)
                        page.mouse.click(x, y)
                    except Exception:
                        pass
                elif info.get("challenge") and ready((current, "cf"), 5.0):
                    # Embedded/legacy Cloudflare check: click the real frame
                    # box first, then fall back to known widget coordinates.
                    if not _click_cloudflare_frame(page, debug=debug):
                        for x, y in ((264, 336), (60, 352), (30, 352), (40, 400)):
                            try:
                                page.mouse.move(x, y, steps=3)
                                page.mouse.click(x, y)
                                page.wait_for_timeout(150)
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

                if (
                    info.get("turnstile")
                    and not info.get("token")
                    and not info.get("aroGate")
                    and click_turnstile is not None
                    and (not desktop_ua or not isinstance(rect, dict))
                    and ready((current, "ts-frame"), 6.0)
                ):
                    try:
                        click_turnstile(page, debug=debug)
                    except Exception:
                        pass

                if info.get("quick") and ready((current, "quick"), 20.0):
                    try:
                        page.evaluate(
                            "() => { const f=document.getElementById('quick-link');"
                            " if (f) f.submit(); }"
                        )
                    except Exception:
                        pass
                    continue

                if info.get("rtg") and ready((current, "rtg"), 15.0):
                    try:
                        page.evaluate(
                            "() => { const f=document.getElementById('rtg');"
                            " if (f) f.submit(); }"
                        )
                    except Exception:
                        pass
                    continue

                get_rect = info.get("getLinkRect")
                if (
                    info.get("getLinkBtn")
                    and not info.get("getLinkDisabled")
                    and not info.get("getLinkHref")
                    and not info.get("adHijack")
                    and not info.get("aroGate")
                    and isinstance(get_rect, dict)
                    and ready((current, "get-link-mouse"), 6.0)
                ):
                    # AroShield rejects programmatic el.click() (isTrusted
                    # false), so use a real mouse click on the enabled button.
                    try:
                        gx = float(get_rect.get("x", 0)) + float(get_rect.get("width", 80)) / 2
                        gy = float(get_rect.get("y", 0)) + float(get_rect.get("height", 40)) / 2
                        page.mouse.move(gx - 8, gy - 4, steps=3)
                        page.wait_for_timeout(120)
                        page.mouse.click(gx, gy)
                    except Exception:
                        pass
                elif (
                    info.get("getLinkBtn")
                    and not info.get("getLinkDisabled")
                    and not info.get("aroGate")
                    and ready((current, "get-link"), 15.0)
                ):
                    # Fallback for gates without a visible rect / clickable box.
                    try:
                        page.evaluate(
                            "() => { const b=document.getElementById('get-link');"
                            " if (b) b.click(); }"
                        )
                    except Exception:
                        pass
                    continue

                # Simple image CAPTCHA: read it first, then let the submit
                # button be clicked with a filled answer (never empty).
                if info.get("captcha"):
                    if not info.get("captchaFilled"):
                        if ready((current, "ocr"), 3.0):
                            solved = _ocr_captcha(page)
                            if debug and solved:
                                print(f"ocr captcha: {solved}", file=sys.stderr, flush=True)
                        continue

                # The site's own continue/get-link button.
                buttons = info.get("buttons") or []
                clicked_this_tick = False
                if (
                    buttons
                    and not info.get("aroGate")
                    and not (
                        info.get("verifyForm")
                        and info.get("turnstile")
                        and not info.get("token")
                    )
                    and ready((current, "click"), 4.0)
                ):
                    try:
                        clicked = page.evaluate(CLICK_JS)
                    except Exception:
                        clicked = None
                    if clicked:
                        clicked_this_tick = True
                        last_click_url = current
                        last_click_at = time.monotonic()
                    if debug and clicked:
                        print(f"clicked {clicked}", file=sys.stderr, flush=True)

                # Submit the gate form once its Turnstile/recaptcha token is
                # present.  Never submit soon after a real button click:
                # reCAPTCHA tokens are single-use, and a double submit
                # (PublicBotsHub/Koyeb) comes back as "reCAPTCHA failed".
                # Give the page's own submit handler a few seconds to navigate
                # or answer before the programmatic safety net fires.
                # LuxeGuard's onSuccess already submits #verifyForm after
                # 300ms; this is a safety net for that and for #go-link pages
                # with no visible submit button.
                has_token_or_no_ts = bool(info.get("token")) or not info.get("turnstile")
                click_recent = (
                    last_click_url == current
                    and time.monotonic() - last_click_at < 6.0
                )
                should_submit_form = (
                    bool(info.get("goForm"))
                    and not info.get("aroGate")
                    and has_token_or_no_ts
                    and not clicked_this_tick
                    and not click_recent
                    and (
                        (info.get("verifyForm") and bool(info.get("token")))
                        or (info.get("recaptcha") and info.get("recaptchaSolved"))
                        or not buttons
                    )
                )
                if should_submit_form and ready((current, "form"), 3.0):
                    form_id = info.get("goFormId") or ""
                    try:
                        page.evaluate(
                            "(fid) => {"
                            " let f = fid ? document.getElementById(fid) : null;"
                            " if (!f) f = document.getElementById('go-link')"
                            "   || document.getElementById('verifyForm');"
                            " if (!f) { const box = document.querySelector("
                            "   '.g-recaptcha, .cf-turnstile, iframe[src*=\"recaptcha\"]');"
                            "   if (box && box.closest) f = box.closest('form'); }"
                            " if (!f) { const b = document.querySelector("
                            "   'button[type=submit], input[type=submit]');"
                            "   if (b && b.closest) f = b.closest('form'); }"
                            " if (!f) return; if (f.requestSubmit) f.requestSubmit();"
                            " else f.submit(); }",
                            form_id,
                        )
                    except Exception:
                        pass

            _write_output(
                out,
                final,
                {
                    "peak_rss_mb": round(peak_rss),
                    "min_avail_mb": (
                        round(min_avail) if min_avail is not None else None
                    ),
                },
            )
            if not final:
                raise SystemExit("gate destination not found")
        finally:
            try:
                browser.close()
            except Exception:
                pass
            if cdp_proc is not None:
                try:
                    os.killpg(os.getpgid(cdp_proc.pid), 9)
                except Exception:  # noqa: BLE001
                    pass
            if cdp_profile is not None:
                shutil.rmtree(cdp_profile, ignore_errors=True)


if __name__ == "__main__":
    main(sys.argv)
