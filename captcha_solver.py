"""Free CAPTCHA helpers for the browser gate worker.

Two key-less "jugad" solvers:

* reCAPTCHA v2 -- switch the challenge to audio mode and transcribe it with
  the free Google speech endpoint (via the SpeechRecognition package).
* Turnstile / Cloudflare managed widget -- click the checkbox inside the
  challenge iframe of a real Chromium and wait for the token.

No API key, no paid service.  Both helpers are best-effort: they return
False quickly when the challenge is not present or cannot be solved.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time

ANCHOR_HINTS = ("recaptcha/api2/anchor", "recaptcha/enterprise/anchor")
BFRAME_HINTS = ("recaptcha/api2/bframe", "recaptcha/enterprise/bframe")
TURNSTILE_HOST = "challenges.cloudflare.com"
RECAPTCHA_BLOCKED_MARKERS = (
    "Try again later",
    "automated queries",
    "can't process your request",
)


def recaptcha_blocked_text(text: str) -> bool:
    """True when Google refused the challenge for this IP/network."""
    return any(marker in (text or "") for marker in RECAPTCHA_BLOCKED_MARKERS)


def recaptcha_blocked(page) -> bool:
    """Detect reCAPTCHA's network-reputation refusal in any open frame.

    Google answers flagged datacenter IPs with "Try again later - Your
    computer or network may be sending automated queries".  Retrying in the
    same browser only repeats the refusal, so callers should stop early.
    """
    for frame in list(getattr(page, "frames", []) or []):
        url = getattr(frame, "url", "") or ""
        if not any(hint in url for hint in BFRAME_HINTS):
            continue
        try:
            text = str(
                frame.evaluate(
                    "() => ((document.body && document.body.innerText) || '')"
                    ".slice(0, 400)"
                )
                or ""
            )
        except Exception:  # noqa: BLE001 - frame may have navigated away
            continue
        if recaptcha_blocked_text(text):
            return True
    return False

MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
)


def _debug(enabled: bool, message: str) -> None:
    if enabled:
        import sys

        print(message, file=sys.stderr, flush=True)


def _find_frame(page, hints: tuple[str, ...]):
    for frame in page.frames:
        url = frame.url or ""
        if any(hint in url for hint in hints):
            return frame
    return None


def _anchor_checked(anchor) -> bool:
    try:
        el = anchor.query_selector("#recaptcha-anchor")
        return bool(el and el.get_attribute("aria-checked") == "true")
    except Exception:  # noqa: BLE001 - frame may be gone
        return False


def _anchor_state(anchor) -> tuple[bool, bool]:
    """Return ``(checked, ready_to_click)`` for a reCAPTCHA anchor frame.

    reCAPTCHA shows a disabled spinner (``recaptcha-checkbox-loading``) while
    its site config loads.  Clicking during that phase is silently ignored, so
    wait for the checkbox to become ready instead of burning the first click.
    """
    try:
        el = anchor.query_selector("#recaptcha-anchor")
        if not el:
            return False, False
        if el.get_attribute("aria-checked") == "true":
            return True, False
        classes = el.get_attribute("class") or ""
        disabled = (
            el.get_attribute("aria-disabled") == "true"
            or "recaptcha-checkbox-disabled" in classes
        )
        loading = "recaptcha-checkbox-loading" in classes
        return False, not disabled and not loading
    except Exception:  # noqa: BLE001 - frame may be gone
        return False, False


def recaptcha_present(page) -> bool:
    try:
        if page.query_selector('iframe[src*="recaptcha"], .g-recaptcha'):
            return True
    except Exception:  # noqa: BLE001
        pass
    return _find_frame(page, ANCHOR_HINTS) is not None


def _download_audio(page, src: str) -> bytes | None:
    # The browser context request shares cookies with the page, which the
    # signed payload URL sometimes needs.
    try:
        resp = page.context.request.get(src, timeout=30000)
        if resp.ok:
            body = resp.body()
            if body:
                return body
    except Exception:  # noqa: BLE001
        pass
    try:
        import httpx
    except ImportError:
        return None
    try:
        resp = httpx.get(src, timeout=30, headers={"User-Agent": MOBILE_UA})
        if resp.status_code == 200 and resp.content:
            return resp.content
    except Exception:  # noqa: BLE001
        pass
    return None


def _transcribe(data: bytes) -> str | None:
    """Transcribe reCAPTCHA's MP3 audio with Google's free STT endpoint.

    ffmpeg already knows how to encode FLAC, so we do not need the external
    ``flac`` binary that SpeechRecognition insists on.
    """
    if not shutil.which("ffmpeg"):
        return None
    tmpdir = tempfile.mkdtemp(prefix="cap_audio_")
    mp3 = os.path.join(tmpdir, "audio.mp3")
    flac = os.path.join(tmpdir, "audio.flac")
    try:
        with open(mp3, "wb") as fh:
            fh.write(data)
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-loglevel",
                "error",
                "-i",
                mp3,
                "-ar",
                "16000",
                "-ac",
                "1",
                "-c:a",
                "flac",
                flac,
            ],
            capture_output=True,
            timeout=30,
        )
        if not os.path.exists(flac) or os.path.getsize(flac) == 0:
            return None
        with open(flac, "rb") as fh:
            payload = fh.read()
        try:
            import httpx
        except ImportError:
            return None
        key = "AIzaSyBOti4mM-6x9WDnZIjIeyEU21OpBXqWBgw"
        url = (
            "https://www.google.com/speech-api/v2/recognize"
            f"?client=chromium&lang=en-US&key={key}&pFilter=0"
        )
        resp = httpx.post(
            url,
            content=payload,
            headers={"Content-Type": "audio/x-flac; rate=16000"},
            timeout=30.0,
        )
        if resp.status_code != 200:
            return None
        for line in resp.text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            for result in obj.get("result") or []:
                for alt in result.get("alternative") or []:
                    text = str(alt.get("transcript") or "")
                    text = re.sub(r"[^A-Za-z0-9' ]", " ", text)
                    text = re.sub(r"\s+", " ", text).strip()
                    if text:
                        return text
        return None
    except Exception:  # noqa: BLE001 - audio/ffmpeg/network issues are non-fatal
        return None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def solve_recaptcha_audio(
    page,
    debug: bool = False,
    rounds: int = 3,
    budget: float | None = None,
) -> bool:
    """Solve a visible reCAPTCHA v2 through its audio challenge.

    ``budget`` caps the total wall time spent solving so the gate worker can
    exit cleanly before the phone server kills it.
    """
    started = time.monotonic()
    hard_deadline = started + budget if budget else None

    def expired() -> bool:
        return hard_deadline is not None and time.monotonic() >= hard_deadline

    def _dbg(message: str) -> None:
        if debug:
            elapsed = time.monotonic() - started
            _debug(True, f"recaptcha +{elapsed:.1f}s {message.removeprefix('recaptcha ')}")

    def frame(hints: tuple[str, ...]):
        try:
            return _find_frame(page, hints)
        except Exception:  # noqa: BLE001 - frame list changes during navigation
            return None

    def checked() -> bool:
        anchor_now = frame(ANCHOR_HINTS)
        return bool(anchor_now is not None and _anchor_checked(anchor_now))

    # Wait for the anchor frame and its checkbox to finish loading before
    # clicking.  Clicking a disabled/loading checkbox is silently ignored and
    # leaves the widget stuck until a full page reload.
    anchor = None
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and not expired():
        anchor = frame(ANCHOR_HINTS)
        if anchor is not None:
            anchor_checked, ready = _anchor_state(anchor)
            if anchor_checked:
                return True
            if ready:
                break
        page.wait_for_timeout(500)
    anchor = frame(ANCHOR_HINTS) or anchor
    if anchor is None:
        return False

    try:
        anchor.click("#recaptcha-anchor", timeout=5000)
    except Exception as exc:  # noqa: BLE001
        _dbg(f"recaptcha anchor click failed: {exc}")
        try:
            anchor.eval_on_selector("#recaptcha-anchor", "el => el.click()")
        except Exception:  # noqa: BLE001
            pass

    bframe = None
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not expired():
        bframe = frame(BFRAME_HINTS)
        if bframe is not None:
            break
        page.wait_for_timeout(500)

    if bframe is None:
        return checked()

    # The bframe URL appears a little before its challenge UI is rendered.
    for _ in range(30):
        if checked():
            return True
        if expired():
            return False
        try:
            if (
                bframe.query_selector("#recaptcha-audio-button")
                or bframe.query_selector("#recaptcha-image-button")
                or bframe.query_selector("#audio-source")
            ):
                break
        except Exception:  # noqa: BLE001
            pass
        page.wait_for_timeout(500)

    def bframe_text() -> str:
        try:
            return str(
                bframe.evaluate(
                    "() => ((document.body && document.body.innerText) || '')"
                    ".slice(0, 400)"
                )
                or ""
            )
        except Exception:  # noqa: BLE001
            return ""

    def click_audio_button() -> bool:
        for js in (False, True):
            try:
                if js:
                    bframe.eval_on_selector(
                        "#recaptcha-audio-button", "el => el.click()"
                    )
                else:
                    bframe.click("#recaptcha-audio-button", timeout=4000)
                return True
            except Exception:  # noqa: BLE001 - not ready / already audio
                page.wait_for_timeout(300)
        return False

    def audio_src() -> str:
        try:
            return str(
                bframe.eval_on_selector(
                    "#audio-source",
                    "el => el.src || el.getAttribute('src') || ''",
                )
                or ""
            )
        except Exception:  # noqa: BLE001
            return ""

    def click_selector(selector: str, timeout: int = 3000) -> bool:
        for js in (False, True):
            try:
                if js:
                    bframe.eval_on_selector(selector, "el => el.click()")
                else:
                    bframe.click(selector, timeout=timeout)
                return True
            except Exception:  # noqa: BLE001
                page.wait_for_timeout(200)
        return False

    blocked_markers = RECAPTCHA_BLOCKED_MARKERS

    for attempt in range(1, rounds + 1):
        if checked():
            return True
        if expired():
            break

        # Switch the visual challenge to audio mode.  If the audio source is
        # not there yet, retry the audio toggle instead of immediately
        # reloading (a reload while the widget is still switching drops the
        # audio challenge altogether).
        src = audio_src()
        wait_until = min(time.monotonic() + 12.0, hard_deadline or 1e18)
        clicked_at = 0.0
        clicks = 0
        while time.monotonic() < wait_until and not src and not expired():
            text_now = bframe_text()
            if any(marker in text_now for marker in blocked_markers):
                _dbg(f"recaptcha blocked: {text_now[:120]!r}")
                return False
            now = time.monotonic()
            if clicks == 0 or (clicks < 3 and now - clicked_at > 3.5):
                click_audio_button()
                clicked_at = now
                clicks += 1
            page.wait_for_timeout(400)
            src = audio_src()

        if not src:
            _dbg(f"recaptcha audio {attempt}: no audio source")
            click_selector("#recaptcha-reload-button")
            page.wait_for_timeout(1200)
            continue

        if expired():
            break
        data = _download_audio(page, src)
        text = _transcribe(data) if data else None
        _dbg(f"recaptcha audio {attempt}: {text!r}")
        if not text:
            click_selector("#recaptcha-reload-button")
            page.wait_for_timeout(1200)
            continue

        filled = False
        try:
            bframe.fill("#audio-response", text)
            filled = True
        except Exception:  # noqa: BLE001
            try:
                bframe.eval_on_selector(
                    "#audio-response",
                    "(el, v) => { el.value = v;"
                    " el.dispatchEvent(new Event('input', {bubbles: true})); }",
                    text,
                )
                filled = True
            except Exception as exc:  # noqa: BLE001
                _dbg(f"recaptcha fill failed: {exc}")
        if not filled:
            return False
        if not click_selector("#recaptcha-verify-button", timeout=4000):
            _dbg("recaptcha submit failed")
            return False

        # Poll for success instead of a fixed sleep: the anchor normally flips
        # in ~1.5-3 s, and shaving the rest speeds up every gate.
        verify_until = min(time.monotonic() + 6.0, hard_deadline or 1e18)
        while time.monotonic() < verify_until:
            if checked():
                _dbg(f"recaptcha solved on attempt {attempt}")
                return True
            page.wait_for_timeout(400)
        if checked():
            _dbg(f"recaptcha solved on attempt {attempt}")
            return True

        msg = bframe_text()
        if any(marker in msg for marker in blocked_markers):
            _dbg(f"recaptcha blocked: {msg[:120]!r}")
            return False
        if "Multiple correct solutions" in msg:
            _dbg("recaptcha asked for multiple solutions; reloading")
            click_selector("#recaptcha-reload-button")
            page.wait_for_timeout(1000)
        # A wrong answer usually loads a fresh clip automatically.

    return checked()


def turnstile_present(page) -> bool:
    try:
        if page.query_selector(".cf-turnstile, [name=cf-turnstile-response]"):
            return True
    except Exception:  # noqa: BLE001
        pass
    return any(TURNSTILE_HOST in (f.url or "") for f in page.frames)


def turnstile_token(page) -> str:
    try:
        token = page.evaluate(
            "() => { const el = document.querySelector('[name=cf-turnstile-response]');"
            " return el ? el.value : ''; }"
        )
        return str(token or "")
    except Exception:  # noqa: BLE001
        return ""


def click_turnstile(page, debug: bool = False) -> bool:
    """Click the Turnstile checkbox; managed mode often passes by itself."""
    if turnstile_token(page):
        return True
    clicked = False
    for frame in page.frames:
        if TURNSTILE_HOST not in (frame.url or ""):
            continue
        try:
            frame.click("body", position={"x": 30, "y": 30}, timeout=3000)
            clicked = True
        except Exception:  # noqa: BLE001
            try:
                frame.click("body", timeout=3000)
                clicked = True
            except Exception:  # noqa: BLE001
                pass
    _debug(debug, f"turnstile click={clicked} token={bool(turnstile_token(page))}")
    return bool(turnstile_token(page))
