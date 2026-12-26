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
    hard_deadline = time.monotonic() + budget if budget else None

    def expired() -> bool:
        return hard_deadline is not None and time.monotonic() >= hard_deadline

    anchor = _find_frame(page, ANCHOR_HINTS)
    if anchor is None:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not expired():
            page.wait_for_timeout(500)
            anchor = _find_frame(page, ANCHOR_HINTS)
            if anchor is not None:
                break
    if anchor is None:
        return False
    if _anchor_checked(anchor):
        return True

    try:
        anchor.click("#recaptcha-anchor", timeout=5000)
    except Exception as exc:  # noqa: BLE001
        _debug(debug, f"recaptcha anchor click failed: {exc}")

    bframe = None
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not expired():
        bframe = _find_frame(page, BFRAME_HINTS)
        if bframe is not None:
            break
        page.wait_for_timeout(500)

    if bframe is None:
        return _anchor_checked(anchor)

    # The bframe URL appears a little before its challenge UI is rendered.
    # Wait for the audio toggle button so the click is not lost.
    for _ in range(30):
        if expired():
            return _anchor_checked(anchor)
        try:
            if bframe.query_selector("#recaptcha-audio-button"):
                break
        except Exception:  # noqa: BLE001
            pass
        page.wait_for_timeout(500)
    page.wait_for_timeout(800)

    for attempt in range(1, rounds + 1):
        if _anchor_checked(anchor):
            return True
        if expired():
            break

        # Switch the visual challenge to the audio challenge.
        for _click_try in range(3):
            try:
                bframe.click("#recaptcha-audio-button", timeout=5000)
                break
            except Exception:  # noqa: BLE001 - already in audio mode / not ready
                page.wait_for_timeout(700)

        src = None
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline and not expired():
            try:
                src = bframe.eval_on_selector("#audio-source", "el => el.src") or None
            except Exception:  # noqa: BLE001
                src = None
            if src:
                break
            page.wait_for_timeout(500)

        if not src:
            _debug(debug, f"recaptcha audio {attempt}: no audio source")
            try:
                bframe.click("#recaptcha-reload-button", timeout=3000)
            except Exception:  # noqa: BLE001
                pass
            page.wait_for_timeout(1500)
            continue

        if expired():
            break
        data = _download_audio(page, src)
        text = _transcribe(data) if data else None
        _debug(debug, f"recaptcha audio {attempt}: {text!r}")
        if not text:
            try:
                bframe.click("#recaptcha-reload-button", timeout=3000)
            except Exception:  # noqa: BLE001
                pass
            page.wait_for_timeout(1500)
            continue

        try:
            bframe.fill("#audio-response", text)
            bframe.click("#recaptcha-verify-button")
        except Exception as exc:  # noqa: BLE001
            _debug(debug, f"recaptcha submit failed: {exc}")
            return False

        page.wait_for_timeout(3500)
        if _anchor_checked(anchor):
            _debug(debug, f"recaptcha solved on attempt {attempt}")
            return True
        # A wrong answer usually loads a fresh clip automatically.

    return _anchor_checked(anchor)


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
