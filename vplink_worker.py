"""Natural headed-Chromium walker for vplink.in short links.

vplink.in does not release the destination to a bare HTTP replay or to a gate
opened with seeded cookies: the ``/links/go`` endpoint validates the whole
browser session (article countdowns, popup hand-offs, JS cookies, AroShield
timing and a passively-solved Turnstile token).  The stock ``gate_worker.py``
also clicks the widget / ``#get-link`` anchor too early, which produces a
decoy ``url: "#"`` answer and triggers the site's ad-click hijack.

This worker mirrors what a real visitor does in a plain CDP-launched Chromium
under Xvfb:

* opens the vplink alias and walks the pipefitter/apnahirework article stages
  with real mouse clicks (variant A/B/C buttons, popups, learn_more.php);
* lets the final vplink gate's own countdown + Turnstile auto-solve run
  without clicking the widget or the anchor;
* captures the real URL returned by ``POST /links/go``;
* follows that URL (``/redirect.php?tok=...``) in the same browser session to
  the final external destination.

Usage:  python vplink_worker.py <url> <output-json>

Environment:
  LINKBOT_WORKER_TIMEOUT  seconds budget (default 285)
  VPLINK_WORKER_DEBUG=1   verbose stderr logging
  GATE_WORKER_DEBUG=1     also enables verbose logging
  LINKBOT_WORKER_PROXY    optional proxy (vplink is normally direct-only)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

try:
    import gate_worker as _gw
except Exception:  # noqa: BLE001 - keep the worker usable if gate_worker changes
    _gw = None  # type: ignore[assignment]


START_URL = ""
MAX_SECONDS = max(30.0, float(os.environ.get("LINKBOT_WORKER_TIMEOUT", "285") or 285))
DEBUG = (
    os.environ.get("VPLINK_WORKER_DEBUG") == "1"
    or os.environ.get("GATE_WORKER_DEBUG") == "1"
)
T0 = time.monotonic()


def log(*args) -> None:
    if DEBUG:
        print(f"[{time.monotonic() - T0:6.1f}]", *args, file=sys.stderr, flush=True)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _host_is(url: str, *domains: str) -> bool:
    host = _host(url)
    return any(host == d or host.endswith("." + d) for d in domains)


def _is_ad_host(url: str) -> bool:
    return _host_is(
        url,
        "asiafilm.org",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "monetag.com",
        "propellerads.com",
    )


def _is_chain_host(url: str) -> bool:
    return _host_is(url, "pipefitter.in", "apnahirework.com")


def _is_gate_loading(url: str, state: dict, is_initial: bool) -> bool:
    """True for a tab that has navigated to the shortener's final gate page.

    ``learn_more.php`` popups land on the same ``vplink.in/<alias>`` URL as
    the initial landing page, which immediately JS-redirects into the article
    chain.  A non-initial tab there is always a gate popup; the initial tab
    only counts once the gate DOM (form/Turnstile container) exists.  Acting
    on this before ``#go-link`` is fully built lets us close the article tabs
    a few seconds earlier and avoids the multi-tab memory spike on Render.
    """
    if _host(url) != _host(START_URL) or _is_redirector(url):
        return False
    return (not is_initial) or bool(state.get("gateDom"))


def _is_redirector(url: str) -> bool:
    """True for a shortener's own intermediate redirect endpoint."""
    try:
        path = urlparse(url).path or ""
    except ValueError:
        return False
    return any(
        part in path
        for part in ("/redirect.php", "/links/go", "/redirect/", "/go/")
    )


def _links_go_redirector(dest: str, request_url: str) -> bool:
    """True for a shortener's own /redirect.php?tok=... answer.

    vplink's ``/links/go`` returns ``https://vplink.in/redirect.php?tok=...``
    on success.  It is not the final destination (Cloudflare + session check
    sit in front of it) and must be followed in the same browser session, but
    treating it as a decoy made the gate reload forever and burn tokens.
    """
    return (
        isinstance(dest, str)
        and dest.startswith(("http://", "https://"))
        and _is_redirector(dest)
        and _host(dest) == _host(request_url)
    )


def _is_destination(url: str) -> bool:
    """True for a real external destination, not a gate/ad/chain page."""
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        return False
    host = _host(url)
    if not host:
        return False
    if _host_is(
        url,
        "vplink.in",
        "arolinks.com",
        "aro.gy",
        "pipefitter.in",
        "apnahirework.com",
        "cloudflare.com",
        "challenges.cloudflare.com",
        "google.com",
        "google.co.in",
        "googleapis.com",
        "gstatic.com",
        "google-analytics.com",
        "googletagmanager.com",
        "cloudflareinsights.com",
        "recaptcha.net",
        "hcaptcha.com",
    ):
        return False
    if _is_ad_host(url):
        return False
    suffix = Path(urlparse(url).path).suffix.lower()
    return suffix not in {
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map",
    }


STATE_JS = r"""
() => {
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 2 && r.height > 2 && s.display !== 'none'
      && s.visibility !== 'hidden' && s.opacity !== '0';
  };
  const info = sel => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    const cx = r.x + r.width / 2, cy = r.y + r.height / 2;
    let hit = '';
    try { const h = document.elementFromPoint(cx, cy); hit = h ? (h.id || h.tagName) : ''; } catch (e) {}
    return {vis: vis(el), text: (el.innerText || '').trim().slice(0, 40),
            disabled: !!el.disabled, hit: hit};
  };
  const goForm = document.getElementById('go-link');
  let token = '';
  if (goForm) {
    const i = goForm.querySelector('input[name="cf-turnstile-response"]');
    token = i ? (i.value || '') : '';
  }
  let finalLink = '';
  try { finalLink = String(window.finalLink || ''); } catch (e) {}
  const gl = document.getElementById('get-link');
  let getLinkHref = '';
  if (gl) {
    const h = String(gl.getAttribute('href') || '');
    if (/^https?:\/\//i.test(h)) getLinkHref = h;
  }
  return {
    url: location.href, title: document.title,
    cookie: document.cookie,
    goForm: !!goForm,
    gateDom: !!document.querySelector('#go-link, .cf-turnstile, #aro-ts, #get-link'),
    token: token,
    finalLink: finalLink,
    getLinkHref: getLinkHref,
    tpTime: (document.getElementById('tp-time') || {}).innerText || '',
    ceTime: (document.getElementById('ce-time') || {}).innerText || '',
    linkTime: (document.getElementById('link1s-time') || {}).innerText || '',
    continueBtn: info('#continueBtn'),
    startBtn: info('#startCountdownBtn'),
    crossBtn: info('#cross-snp2'),
    tpBtn: info('#tp-snp2'),
    btn7: info('#btn7'),
    btn6: info('#btn6'),
    btn1: info('#btn1'),
    btn1a: info('a#btn1'),
    adOverlay: info('#adOverlay'),
    aroMsg: ((document.getElementById('aro-ts-msg') || {}).innerText || '').trim(),
    tsFrame: !!document.querySelector('#aro-ts iframe'),
    tsChild: !!document.querySelector('#aro-ts > *'),
    tsHtmlLen: (document.getElementById('aro-ts') || {}).innerHTML ? document.getElementById('aro-ts').innerHTML.length : 0,
  };
}
"""

JS_REDIRECT_RE = re.compile(
    r"""(?:window|document|top|self|parent)?\s*\.?\s*location"""
    r"""(?:\s*\.\s*href)?\s*(?:=|\.replace\s*\(|\.assign\s*\()\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
META_REFRESH_RE = re.compile(
    r"""<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*url=([^"'>\s]+)""",
    re.IGNORECASE,
)
JSON_URL_RE = re.compile(
    r"""["'](?:url|link|target|destination|redirect|redirect_url|final_url)["']\s*:\s*["'](https?://[^"']+)["']""",
    re.IGNORECASE,
)


def _unescape_target(raw: str) -> str:
    return (
        raw.replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("&amp;", "&")
        .strip()
    )


def _redirect_from_html(html: str) -> str | None:
    for pattern in (JS_REDIRECT_RE, META_REFRESH_RE, JSON_URL_RE):
        for match in pattern.finditer(html or ""):
            target = _unescape_target(match.group(1))
            if target.startswith(("http://", "https://")) and target != "#":
                return target
    return None


class Tab:
    def __init__(self, page, idx: int) -> None:
        self.page = page
        self.idx = idx
        self.actions: dict[str, float] = {}
        self.variant_logged: str | None = None
        self.plain_since: float | None = None
        self.last_state_log = 0.0
        self.gate_logged = False
        self.last_ts_click = 0.0
        self.gate_clicks = 0
        self.is_initial = False


tabs: dict[int, Tab] = {}
next_idx = [0]
RESULT: dict[str, object] = {
    "done": False,
    "final": None,
    "redirect_url": None,
    "reason": "",
    "decoys": 0,
}
FOLLOWING_REDIRECT = False
NAV_DESTINATIONS: list[str] = []


def tab_for(page) -> Tab:
    key = id(page)
    tab = tabs.get(key)
    if tab is None:
        tab = Tab(page, next_idx[0])
        next_idx[0] += 1
        tabs[key] = tab
        try:
            page.on(
                "framenavigated",
                lambda frame, t=tab: log(
                    f"NAV tab{t.idx}", frame.url[:150]
                )
                if frame == t.page.main_frame
                else None,
            )
        except Exception:  # noqa: BLE001
            pass
        log(f"NEW TAB tab{tab.idx} url={page.url[:120]}")
    return tab


def on_response(resp) -> None:
    """Capture the real destination from a /links/go POST JSON response."""
    try:
        if "/links/go" not in resp.url:
            return
        if getattr(resp.request, "method", "") != "POST":
            return
        body = resp.text()[:2000]
        try:
            data = json.loads(body)
        except Exception:  # noqa: BLE001
            data = None
        dest = data.get("url") if isinstance(data, dict) else None
        log(f"GO-RESP status={resp.status} url={dest!r} body={body[:180]!r}")
        if isinstance(dest, str) and dest.startswith("http"):
            if _links_go_redirector(dest, resp.url):
                if not RESULT["redirect_url"]:
                    RESULT["redirect_url"] = dest
                    RESULT["reason"] = "links/go redirect"
                    log("links/go redirect ->", dest[:160])
            elif _is_destination(dest):
                if not RESULT["redirect_url"]:
                    RESULT["redirect_url"] = dest
                    if _is_redirector(dest):
                        RESULT["reason"] = "links/go redirect"
                    else:
                        RESULT["final"] = dest
                        RESULT["done"] = True
                        RESULT["reason"] = "links/go direct destination"
            else:
                # Failed answer (self URL or chain host): ask for a fresh token.
                RESULT["decoys"] = int(RESULT["decoys"] or 0) + 1
                log(
                    "links/go decoy url=",
                    repr(dest),
                    "count=",
                    RESULT["decoys"],
                )
        elif isinstance(dest, str) and dest in ("", "#"):
            RESULT["decoys"] = int(RESULT["decoys"] or 0) + 1
            log(
                "links/go decoy url=",
                repr(dest),
                "count=",
                RESULT["decoys"],
            )
    except Exception as exc:  # noqa: BLE001
        log("resp err", str(exc)[:100])


def on_request(req) -> None:
    if not FOLLOWING_REDIRECT:
        return
    try:
        if req.is_navigation_request() and _is_destination(req.url):
            NAV_DESTINATIONS.append(req.url)
            log(f"REDIRECT-NAV {req.url[:160]}")
    except Exception:  # noqa: BLE001
        pass


def click_el(tab: Tab, selector: str, label: str) -> bool:
    page = tab.page
    try:
        page.bring_to_front()
        page.wait_for_timeout(120)
        el = page.query_selector(selector)
        if not el:
            log(f"tab{tab.idx} click {label}: missing")
            return False
        try:
            el.scroll_into_view_if_needed(timeout=2000)
        except Exception:  # noqa: BLE001
            pass
        page.wait_for_timeout(150)
        box = el.bounding_box()
        if not box:
            log(f"tab{tab.idx} click {label}: no box")
            return False
        cx = box["x"] + box["width"] / 2
        cy = box["y"] + box["height"] / 2
        hit = page.evaluate(
            """(sel) => { const el=document.querySelector(sel); if(!el) return 'missing';
               const r=el.getBoundingClientRect(); const cx=r.x+r.width/2, cy=r.y+r.height/2;
               const h=document.elementFromPoint(cx,cy); if(!h) return 'none';
               if (h===el || el.contains(h) || h.contains(el)) return 'ok';
               return (h.id ? '#'+h.id : h.tagName) + ':' + (h.className||'').toString().slice(0,30); }""",
            selector,
        )
        log(
            f"tab{tab.idx} click {label} at ({round(cx)},{round(cy)}) "
            f"hit={hit} box={round(box['width'])}x{round(box['height'])}"
        )
        page.mouse.move(cx - 35, cy - 12, steps=3)
        page.wait_for_timeout(100)
        page.mouse.move(cx - 4, cy, steps=4)
        page.wait_for_timeout(90)
        page.mouse.click(cx, cy)
        return True
    except Exception as exc:  # noqa: BLE001
        log(f"tab{tab.idx} click {label} err {str(exc)[:100]}")
        return False


def learn_more_url(url: str) -> str | None:
    parts = urlparse(url)
    segments = [seg for seg in parts.path.split("/") if seg]
    if not segments:
        return None
    return f"{parts.scheme}://{parts.netloc}/{segments[0]}/learn_more.php"


def handle_consumed_articles() -> None:
    """Variant A fallback after tp-snp2 opens a plain popup / ad overlay.

    The main tab still sits on the article; a real user's Continue link points
    at ``learn_more.php``.  Navigate there with the article as referer once the
    popup(s) are plain articles (not another chain variant).
    """
    for tab in list(tabs.values()):
        if tab.actions.get("tpBtn") and not tab.actions.get("went_learn_more"):
            try:
                state = tab.page.evaluate(STATE_JS)
            except Exception:  # noqa: BLE001
                continue
            url = str(state.get("url", ""))
            if not _is_chain_host(url):
                continue
            others = [
                other
                for other in tabs.values()
                if other is not tab and not other.page.is_closed()
            ]
            active_other = any(
                other.variant_logged in ("A", "B", "C") for other in others
            )
            plain_other = any(
                other.plain_since and other.variant_logged is None for other in others
            )
            elapsed = time.time() - tab.actions["tpBtn"]
            if elapsed > 8.0 and not active_other and (plain_other or not others):
                lm = learn_more_url(url)
                if lm:
                    tab.actions["went_learn_more"] = time.time()
                    log(
                        f"tab{tab.idx} fallback: navigating main tab to {lm} "
                        f"(referer={url[:90]})"
                    )
                    try:
                        tab.page.bring_to_front()
                        tab.page.goto(
                            lm,
                            wait_until="domcontentloaded",
                            timeout=30000,
                            referer=url,
                        )
                    except Exception as exc:  # noqa: BLE001
                        log("fallback goto err", str(exc)[:100])


def tick_article(tab: Tab, state: dict) -> None:
    page = tab.page
    url = str(state.get("url", ""))
    variant = None
    if state.get("tpBtn") or state.get("continueBtn") or state.get("gcont"):
        variant = "A"
    if state.get("startBtn") or state.get("crossBtn"):
        variant = "B"
    if state.get("btn7") or state.get("btn6") or state.get("btn1") or state.get("btn1a"):
        variant = "C"
    if variant and tab.variant_logged != variant:
        tab.variant_logged = variant
        log(
            f"tab{tab.idx} ARTICLE variant={variant} url={url[:110]} "
            f"cookie={str(state.get('cookie', ''))[:140]!r} "
            f"times tp={state.get('tpTime')} ce={state.get('ceTime')} "
            f"link={state.get('linkTime')}"
        )

    now = time.time()
    if now - tab.last_state_log > 4.0:
        tab.last_state_log = now
        bits = []
        for key in (
            "continueBtn", "startBtn", "crossBtn", "tpBtn", "btn7", "btn6",
            "btn1", "adOverlay",
        ):
            val = state.get(key)
            if val and val.get("vis"):
                bits.append(
                    f"{key}({str(val.get('text', ''))[:12]},"
                    f"dis={int(bool(val.get('disabled')))},hit={val.get('hit')})"
                )
        log(
            f"tab{tab.idx} STATE {url[:88]} var={variant} "
            f"times tp={state.get('tpTime')} ce={state.get('ceTime')} "
            f"link={state.get('linkTime')} vis={' '.join(bits)}"
        )

    plain = (
        variant is None
        and _is_chain_host(url)
        and "/learn_more" not in url
    )
    if plain:
        if tab.plain_since is None:
            tab.plain_since = time.time()
        return
    tab.plain_since = None

    cb = state.get("continueBtn")
    if cb and cb.get("vis") and not tab.actions.get("continueBtn"):
        tab.actions["continueBtn"] = time.time()
        if click_el(tab, "#continueBtn", "continueBtn"):
            page.wait_for_timeout(200)
        return

    sb = state.get("startBtn")
    if sb and sb.get("vis") and not sb.get("disabled") and not tab.actions.get("startBtn"):
        tab.actions["startBtn"] = time.time()
        if click_el(tab, "#startCountdownBtn", "startCountdownBtn"):
            page.wait_for_timeout(150)
        return

    b6 = state.get("btn6")
    b7 = state.get("btn7")
    if (
        not (b7 and b7.get("vis"))
        and b6
        and b6.get("vis")
        and not tab.actions.get("btn6")
    ):
        tab.actions["btn6"] = time.time()
        log(f"tab{tab.idx} clicking btn6 Verify")
        if click_el(tab, "#btn6", "btn6"):
            page.wait_for_timeout(250)
        return

    if b7 and b7.get("vis") and not b7.get("disabled") and not tab.actions.get("btn7"):
        tab.actions["btn7"] = time.time()
        log(f"tab{tab.idx} clicking btn7")
        if click_el(tab, "#btn7", "btn7"):
            page.wait_for_timeout(500)
            try:
                state2 = page.evaluate(STATE_JS)
                b1 = (
                    state2.get("btn1")
                    if (state2.get("btn1") and state2.get("btn1").get("vis"))
                    else state2.get("btn1a")
                )
                if b1 and b1.get("vis") and not tab.actions.get("btn1"):
                    tab.actions["btn1"] = time.time()
                    log(f"tab{tab.idx} btn1 visible after btn7; clicking anchor")
                    click_el(tab, "#btn1", "btn1")
            except Exception:  # noqa: BLE001
                pass
        return

    tp = state.get("tpBtn")
    if tp and tp.get("vis") and not tab.actions.get("tpBtn"):
        tab.actions["tpBtn"] = time.time()
        log(f"tab{tab.idx} clicking tp-snp2")
        if click_el(tab, "#tp-snp2", "tp-snp2"):
            page.wait_for_timeout(300)
        return

    cr = state.get("crossBtn")
    if cr and cr.get("vis") and not tab.actions.get("crossBtn"):
        tab.actions["crossBtn"] = time.time()
        log(f"tab{tab.idx} clicking cross-snp2")
        if click_el(tab, "#cross-snp2", "cross-snp2"):
            page.wait_for_timeout(300)
        return


def handle_gate(tab: Tab, state: dict) -> None:
    """Let the gate's own countdown + passive Turnstile submit /links/go.

    Do NOT click the Turnstile widget or ``#get-link`` anchor: clicking the
    anchor triggers the site's ad hijack and early/interactive tokens have
    been observed to come back as the decoy ``url: "#"``.
    """
    if not tab.gate_logged:
        tab.gate_logged = True
        log(
            f"tab{tab.idx} GATE loaded url={state.get('url')} "
            f"cookie={state.get('cookie')!r}"
        )
    token = str(state.get("token") or "")
    if token and not tab.actions.get("token_logged"):
        tab.actions["token_logged"] = time.time()
        log(f"tab{tab.idx} GATE TOKEN len={len(token)}")
    now = time.time()
    if now - tab.last_state_log > 4.0:
        tab.last_state_log = now
        log(
            f"tab{tab.idx} GATE STATE token={len(token)} "
            f"tsChild={state.get('tsChild')} tsFrame={state.get('tsFrame')} "
            f"tsHtmlLen={state.get('tsHtmlLen')} msg={state.get('aroMsg')!r} "
            f"url={str(state.get('url', ''))[:80]}"
        )
    gate_host = _host(str(state.get("url", "")))
    for key in ("finalLink", "getLinkHref"):
        val = state.get(key)
        if not (isinstance(val, str) and val.startswith("http") and _is_destination(val)):
            continue
        if _host(val) == gate_host or _is_redirector(val):
            # Internal redirector (e.g. arolinks.com/redirect.php?tok=...):
            # follow it in the same browser session instead of returning it.
            if not RESULT["redirect_url"]:
                RESULT["redirect_url"] = val
                RESULT["reason"] = "gate redirector"
            continue
        RESULT["final"] = val
        RESULT["done"] = True
        RESULT["reason"] = "gate success link"


def follow_redirect(context, redirect_url: str, gate_tab: Tab | None) -> str | None:
    """Open the /redirect.php?tok=... URL in the same browser session."""
    global FOLLOWING_REDIRECT
    FOLLOWING_REDIRECT = True
    page = None
    if gate_tab is not None:
        try:
            if not gate_tab.page.is_closed():
                page = gate_tab.page
        except Exception:  # noqa: BLE001
            page = None
    if page is None:
        try:
            page = context.pages[0] if context.pages else context.new_page()
        except Exception:  # noqa: BLE001
            return None
    current = redirect_url

    def goto_timeout_ms(cap_ms: int) -> int:
        remaining = T0 + MAX_SECONDS + 20.0 - time.monotonic()
        return int(max(3000.0, min(float(cap_ms), remaining * 1000.0)))

    for _ in range(4):
        if time.monotonic() >= T0 + MAX_SECONDS + 18.0:
            break
        try:
            page.bring_to_front()
        except Exception:  # noqa: BLE001
            pass
        log(f"FOLLOW {current[:160]}")
        try:
            page.goto(
                current,
                wait_until="domcontentloaded",
                timeout=goto_timeout_ms(30000),
            )
        except Exception as exc:  # noqa: BLE001
            log("follow goto err", str(exc)[:120])
        deadline = time.monotonic() + 15.0
        # The main loop stops at MAX_SECONDS; allow a small grace period for
        # the final redirect (resolver kills us at MAX_SECONDS + 35s).
        while (
            time.monotonic() < T0 + MAX_SECONDS + 15.0
            and time.monotonic() < deadline
        ):
            page.wait_for_timeout(400)
            if NAV_DESTINATIONS:
                return NAV_DESTINATIONS[-1]
            try:
                cur = page.url
            except Exception:  # noqa: BLE001
                cur = ""
            if _is_destination(cur):
                return cur
            if cur.startswith("chrome-error://"):
                break
        if NAV_DESTINATIONS:
            return NAV_DESTINATIONS[-1]
        try:
            html = page.content()
        except Exception:  # noqa: BLE001
            html = ""
        nxt = _redirect_from_html(html)
        if not nxt or nxt == current:
            try:
                cur = page.url
            except Exception:  # noqa: BLE001
                cur = ""
            if _is_destination(cur):
                return cur
            break
        if _is_destination(nxt):
            log(f"FOLLOW html target {nxt[:160]}")
            # Navigate once so redirects/challenges finish, but the target is
            # already a valid external destination if navigation fails.
            try:
                page.goto(
                    nxt,
                    wait_until="domcontentloaded",
                    timeout=goto_timeout_ms(20000),
                )
            except Exception:  # noqa: BLE001
                pass
            return NAV_DESTINATIONS[-1] if NAV_DESTINATIONS else nxt
        current = nxt
    if NAV_DESTINATIONS:
        return NAV_DESTINATIONS[-1]
    return None


def main(argv: list[str]) -> None:
    global START_URL
    if len(argv) != 3:
        raise SystemExit("usage: vplink_worker.py <url> <output-json>")
    start_url, out_path = argv[1], Path(argv[2])
    START_URL = start_url
    proxy = None
    if _gw is not None:
        raw_proxy = os.environ.get("LINKBOT_WORKER_PROXY", "")
        proxy = _gw._proxy_config(raw_proxy) if raw_proxy else None
    exe = None
    if _gw is not None:
        exe = _gw._chromium_executable()
    if not exe:
        for name in ("chromium-browser", "chromium", "google-chrome"):
            exe = shutil.which(name)
            if exe:
                break
    if not exe:
        raise SystemExit("vplink_worker: Chromium executable not found")
    if not os.environ.get("DISPLAY", "").strip():
        raise SystemExit("vplink_worker: DISPLAY is required (run under xvfb-run)")

    browser = None
    proc = None
    profile = None
    with sync_playwright() as pw:
        try:
            if _gw is not None:
                browser, proc, profile = _gw._cdp_launch(
                    pw,
                    exe,
                    ua=None,
                    proxy=proxy,
                    viewport={"width": 1365, "height": 900},
                )
            else:
                raise RuntimeError("gate_worker helper unavailable")
        except Exception as exc:  # noqa: BLE001
            log("cdp launch failed", str(exc)[:160])
            raise SystemExit("vplink_worker: CDP launch failed") from exc
        try:
            context = browser.contexts[0] if browser.contexts else browser.new_context()
            context.on("response", on_response)
            context.on("request", on_request)
            context.on("page", lambda pg: tab_for(pg))
            page = context.pages[0] if context.pages else context.new_page()
            first_tab = tab_for(page)
            first_tab.is_initial = True
            if _gw is not None and hasattr(_gw, "_available_memory_mb"):
                try:
                    log(
                        f"memory total={_gw._benv.memory_info_mb()[0]}MB "
                        f"available={_gw._available_memory_mb()}MB "
                        f"low_mem={_gw._benv.low_memory_mode()}"
                    )
                except Exception:  # noqa: BLE001
                    pass
            try:
                log("goto", start_url)
                page.goto(start_url, wait_until="domcontentloaded", timeout=45000)
            except Exception as exc:  # noqa: BLE001
                log("goto err", str(exc)[:120])

            last_mem_check = 0.0
            last_decoy_reload = 0.0
            last_decoy_count = 0
            peak_rss = 0.0
            min_avail_seen: float | None = None
            while time.monotonic() - T0 < MAX_SECONDS and not RESULT["done"]:
                try:
                    if page.is_closed():
                        live = [p for p in context.pages if not p.is_closed()]
                        if not live:
                            break
                        page = live[0]
                    page.wait_for_timeout(400)
                except Exception:  # noqa: BLE001 - tab closed by cleanup
                    live = [p for p in context.pages if not p.is_closed()]
                    if not live:
                        break
                    page = live[0]
                    continue
                if RESULT["redirect_url"] and not RESULT["final"]:
                    # /links/go returned a real URL; stop walking and follow it.
                    break
                decoys = int(RESULT["decoys"] or 0)
                if (
                    decoys > last_decoy_count
                    and decoys <= 3
                    and not RESULT["redirect_url"]
                    and time.monotonic() - last_decoy_reload > 15.0
                ):
                    last_decoy_count = decoys
                    gate_tab = next(
                        (
                            t
                            for t in tabs.values()
                            if t.gate_logged and not t.page.is_closed()
                        ),
                        None,
                    )
                    if gate_tab is not None:
                        last_decoy_reload = time.monotonic()
                        log(
                            f"tab{gate_tab.idx} GATE decoy #{decoys} -> "
                            "reloading gate for a fresh Turnstile token"
                        )
                        gate_tab.actions.pop("token_logged", None)
                        gate_tab.last_ts_click = 0.0
                        try:
                            gate_tab.page.reload(
                                wait_until="domcontentloaded", timeout=20000
                            )
                        except Exception as exc:  # noqa: BLE001
                            log("gate reload err", str(exc)[:120])
                        page = gate_tab.page
                        continue
                pages = list(context.pages)
                gate_tabs: list[tuple[object, Tab, dict]] = []
                gate_loading: list[tuple[object, Tab, dict]] = []
                for pg in pages:
                    try:
                        if pg.is_closed():
                            continue
                    except Exception:  # noqa: BLE001
                        continue
                    tab = tab_for(pg)
                    try:
                        state = pg.evaluate(STATE_JS)
                    except Exception:  # noqa: BLE001
                        continue
                    if not isinstance(state, dict):
                        continue
                    url = str(state.get("url", ""))
                    if state.get("goForm"):
                        handle_gate(tab, state)
                        gate_tabs.append((pg, tab, state))
                        continue
                    if _is_gate_loading(url, state, tab.is_initial):
                        gate_loading.append((pg, tab, state))
                        continue
                    if _is_chain_host(url):
                        if "/learn_more" in url or "learn_more.php" in url:
                            continue
                        tick_article(tab, state)
                        continue
                    if _is_ad_host(url):
                        log(f"tab{tab.idx} closing ad tab {url[:100]}")
                        try:
                            pg.close()
                        except Exception:  # noqa: BLE001
                            pass
                        tabs.pop(id(pg), None)
                # Once the final gate tab is open (or a gate popup has just
                # navigated to the gate URL and is still building its DOM),
                # the pipefitter article tabs and any duplicate gate popups
                # are no longer needed.  Keeping only one tab saves
                # ~150-300 MB (critical on the 512 MB Render instance) and
                # does not affect the gate: the vplink gate page is
                # self-contained and uses shared cookies.
                if gate_tabs or gate_loading:
                    keep_pg = None
                    if gate_tabs:
                        keep_pg = next(
                            (
                                pg
                                for pg, _tab, st in gate_tabs
                                if str(st.get("token") or "")
                            ),
                            gate_tabs[0][0],
                        )
                        phase = "after gate loaded"
                    else:
                        keep_pg = gate_loading[0][0]
                        phase = "while gate loading"
                    closed_any = False
                    for pg in list(context.pages):
                        if pg is keep_pg:
                            continue
                        try:
                            if pg.is_closed():
                                continue
                        except Exception:  # noqa: BLE001
                            continue
                        tab = tabs.get(id(pg))
                        log(
                            f"tab{tab.idx if tab else '?'} closing extra tab "
                            f"{phase}"
                        )
                        try:
                            pg.close()
                            closed_any = True
                        except Exception:  # noqa: BLE001
                            pass
                        tabs.pop(id(pg), None)
                    if closed_any and _gw is not None:
                        try:
                            _gw._benv.malloc_trim()
                        except Exception:  # noqa: BLE001
                            pass
                    page = keep_pg
                if any(tab.actions.get("tpBtn") for tab in tabs.values()):
                    handle_consumed_articles()
                now = time.monotonic()
                if now - last_mem_check > 5.0 and _gw is not None:
                    last_mem_check = now
                    avail = _gw._available_memory_mb()
                    rss = 0.0
                    if proc is not None and profile is not None:
                        try:
                            rss = _gw._benv.process_tree_rss_mb(
                                proc.pid, str(profile)
                            )
                        except Exception:  # noqa: BLE001
                            rss = 0.0
                    peak_rss = max(peak_rss, rss)
                    if avail is not None:
                        min_avail_seen = (
                            avail
                            if min_avail_seen is None
                            else min(min_avail_seen, avail)
                        )
                    log(
                        f"MEM available={avail if avail is None else round(avail)}MB "
                        f"chromium={rss:.0f}MB"
                    )
                    min_avail_cfg = _gw._benv.chromium_min_avail_mb()
                    max_rss = _gw._benv.chromium_max_rss_mb()
                    low = avail is not None and avail < 40.0
                    heavy = rss > max_rss * 0.9
                    gate_open = any(t.gate_logged for t in tabs.values())
                    cleaned = False
                    if (low or heavy) and gate_open:
                        log(
                            f"LOW-MEM available="
                            f"{avail if avail is None else round(avail)}MB "
                            f"chromium={rss:.0f}MB -> closing non-gate tabs"
                        )
                        for pg in list(context.pages):
                            tab = tabs.get(id(pg))
                            if tab is not None and tab.gate_logged:
                                continue
                            try:
                                if pg.is_closed():
                                    continue
                                pg.close()
                                cleaned = True
                            except Exception:  # noqa: BLE001
                                pass
                            tabs.pop(id(pg), None)
                        if cleaned:
                            try:
                                _gw._benv.malloc_trim()
                            except Exception:  # noqa: BLE001
                                pass
                    if (
                        avail is not None and avail < min_avail_cfg
                    ) or (rss > max_rss and not cleaned):
                        log(
                            f"LOW-MEM abort available="
                            f"{avail if avail is None else round(avail)}MB "
                            f"chromium={rss:.0f}MB (closing browser gracefully)"
                        )
                        break

            if RESULT["redirect_url"] and not RESULT["final"]:
                gate_tab = next(
                    (
                        t
                        for t in tabs.values()
                        if t.gate_logged
                        and not t.page.is_closed()
                    ),
                    None,
                )
                final = follow_redirect(
                    context, str(RESULT["redirect_url"]), gate_tab
                )
                if final:
                    RESULT["final"] = final
                    RESULT["done"] = True
                    RESULT["reason"] = "redirect followed"

            final = str(RESULT.get("final") or "")
            log(
                f"END done={RESULT['done']} final={final[:180]} "
                f"reason={RESULT['reason']}"
            )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(
                    {
                        "url": final,
                        "mem": {
                            "peak_rss_mb": round(peak_rss),
                            "min_avail_mb": (
                                round(min_avail_seen)
                                if min_avail_seen is not None
                                else None
                            ),
                        },
                    }
                ),
                encoding="utf-8",
            )
            if not final:
                raise SystemExit("vplink destination not found")
        finally:
            try:
                if browser is not None:
                    browser.close()
            except Exception:  # noqa: BLE001
                pass
            if proc is not None:
                try:
                    os.killpg(os.getpgid(proc.pid), 9)
                except Exception:  # noqa: BLE001
                    pass
            if profile is not None:
                shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    main(sys.argv)
