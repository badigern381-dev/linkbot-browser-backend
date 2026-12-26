#!/usr/bin/env python3
"""Run the remote browser backend on an ephemeral GitHub Actions runner.

The runner has ~16 GB RAM and 4 CPUs, enough for headed Chromium + Turnstile
and reCAPTCHA, unlike Render's 512 MB free instance.  This script:

* acts as a tiny gatekeeper (``--check``) so the hourly schedule only starts a
  backend when no healthy runner is already active;
* starts Xvfb, ``remote_browser_server.py`` and a Cloudflare quick tunnel;
* publishes the tunnel URL to ntfy so the Render bot can discover it;
* keeps everything alive, restarts crashed components, republishes the URL and
  dispatches a successor run shortly before GitHub's 6 hour job limit.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKFLOW_FILE = os.environ.get("WORKFLOW_FILE", "browser-backend.yml")
SERVER_PORT = int(os.environ.get("BACKEND_PORT", "8899"))

RUN_SECONDS = float(os.environ.get("BACKEND_RUN_SECONDS", str(5 * 3600 + 30 * 60)))
HANDOFF_SECONDS = float(os.environ.get("BACKEND_HANDOFF_SECONDS", "600"))
HEALTHY_AGE_SECONDS = float(
    os.environ.get("BACKEND_HEALTHY_AGE_SECONDS", str(5 * 3600 + 30 * 60))
)
PUBLISH_EVERY = float(os.environ.get("BACKEND_PUBLISH_EVERY", "180"))
PROBE_EVERY = 20.0
CLOUDFLARED_URL = (
    "https://github.com/cloudflare/cloudflared/releases/latest/download/"
    "cloudflared-linux-amd64"
)
CF_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")
API = "https://api.github.com"


def publish_diag(line: str) -> None:
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    if not topic:
        return
    try:
        req = urllib.request.Request(
            f"https://ntfy.sh/{topic}",
            data=("diag " + line[:320]).encode("utf-8"),
            method="POST",
            headers={"User-Agent": "linkbot-cloud-backend", "Title": "diag"},
        )
        with urllib.request.urlopen(req, timeout=6) as resp:
            resp.read()
    except Exception:  # noqa: BLE001 - diagnostics are best effort
        pass


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)
    if os.environ.get("BACKEND_DIAG", "").strip() == "1":
        publish_diag(f"[{ts}] {msg}")


# --------------------------------------------------------------------------
# GitHub API helpers (gatekeeper + handoff dispatch + daily heartbeat commit)


def gh_request(
    method: str, path: str, body: dict | None = None, timeout: float = 25.0
) -> tuple[int, dict]:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "linkbot-cloud-backend",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + path, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        parsed: dict = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                parsed = {}
        return resp.status, parsed


def _run_age_seconds(run: dict, now: datetime) -> float:
    raw = str(run.get("created_at") or "")
    try:
        created = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    return max(0.0, (now - created).total_seconds())


def should_take_over() -> tuple[bool, str]:
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    my_id_raw = os.environ.get("GITHUB_RUN_ID", "").strip()
    if not repo or not my_id_raw.isdigit():
        return True, "no repo context"
    my_id = int(my_id_raw)
    try:
        _, data = gh_request(
            "GET",
            f"/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs?per_page=60",
        )
    except Exception as exc:  # noqa: BLE001 - fail open so the backend still runs
        return True, f"api error: {exc}"
    runs = data.get("workflow_runs") if isinstance(data, dict) else None
    now = datetime.now(timezone.utc)
    active_short: list[int] = []
    for run in runs or []:
        if not isinstance(run, dict):
            continue
        try:
            rid = int(run.get("id") or 0)
        except (TypeError, ValueError):
            continue
        if rid == my_id:
            continue
        status = str(run.get("status") or "")
        if status not in (
            "in_progress",
            "queued",
            "waiting",
            "requested",
            "pending",
        ):
            continue
        if _run_age_seconds(run, now) < HEALTHY_AGE_SECONDS:
            active_short.append(rid)
    if active_short and my_id > min(active_short):
        return False, f"run {min(active_short)} is active"
    return True, "start"


def dispatch_successor() -> bool:
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo:
        return False
    try:
        status, _ = gh_request(
            "POST",
            f"/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/dispatches",
            {"ref": "main"},
        )
        return status in (200, 201, 204)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")[:200]
        except Exception:  # noqa: BLE001
            pass
        log(f"dispatch HTTP {exc.code}: {body}")
        return False
    except Exception as exc:  # noqa: BLE001
        log(f"dispatch error: {exc}")
        return False


def heartbeat_commit() -> None:
    """Push at most one tiny commit per day so scheduled workflows stay enabled."""
    try:
        last = subprocess.run(
            ["git", "log", "-1", "--format=%ct"],
            cwd=HERE,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if last.returncode == 0 and last.stdout.strip().isdigit():
            if time.time() - float(last.stdout.strip()) < 20 * 3600:
                return
        (HERE / ".heartbeat").write_text(
            datetime.now(timezone.utc).isoformat() + "\n", encoding="utf-8"
        )
        subprocess.run(["git", "add", ".heartbeat"], cwd=HERE, check=True, timeout=15)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=linkbot-backend",
                "-c",
                "user.email=linkbot-backend@users.noreply.github.com",
                "commit",
                "-m",
                "chore: backend heartbeat",
            ],
            cwd=HERE,
            check=True,
            timeout=20,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["git", "push", "origin", "HEAD:main"],
            cwd=HERE,
            check=True,
            timeout=30,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        log("heartbeat commit pushed")
    except Exception as exc:  # noqa: BLE001 - never break the backend for this
        log(f"heartbeat skipped: {exc}")


# --------------------------------------------------------------------------
# Local services


def http_json(url: str, timeout: float = 5.0) -> tuple[int, dict]:
    req = urllib.request.Request(
        url, headers={"User-Agent": "linkbot-remote/1.0"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
        try:
            data = json.loads(raw or "{}")
        except ValueError:
            data = {}
        return resp.status, data if isinstance(data, dict) else {}


def probe_local() -> bool:
    try:
        status, data = http_json(
            f"http://127.0.0.1:{SERVER_PORT}/healthz", timeout=4
        )
        return status == 200 and data.get("status") == "ok"
    except Exception:  # noqa: BLE001
        return False


def probe_tunnel(url: str) -> bool:
    try:
        status, data = http_json(url.rstrip("/") + "/healthz", timeout=12)
        return status == 200 and data.get("status") == "ok"
    except Exception:  # noqa: BLE001
        return False


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass


def _free_display() -> int:
    for num in range(99, 120):
        if not Path(f"/tmp/.X{num}-lock").exists() and not Path(
            f"/tmp/.X11-unix/X{num}"
        ).exists():
            return num
    return 99


def start_xvfb() -> tuple[subprocess.Popen, str]:
    num = _free_display()
    display = f":{num}"
    proc = subprocess.Popen(
        [
            "Xvfb",
            display,
            "-screen",
            "0",
            "1366x900x24",
            "-nolisten",
            "tcp",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    for _ in range(120):
        if proc.poll() is not None:
            raise RuntimeError(f"Xvfb exited rc={proc.returncode}")
        if Path(f"/tmp/.X11-unix/X{num}").exists():
            return proc, display
        time.sleep(0.1)
    raise RuntimeError("Xvfb socket did not appear")


def start_server(env: dict[str, str]) -> subprocess.Popen:
    fh = open("/tmp/remote_server.log", "ab")
    proc = subprocess.Popen(
        [sys.executable, "-u", str(HERE / "remote_browser_server.py")],
        cwd=str(HERE),
        env=env,
        stdout=fh,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    fh.close()
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError(f"remote server exited rc={proc.returncode}")
        if probe_local():
            log(f"remote browser server healthy on 127.0.0.1:{SERVER_PORT}")
            return proc
        time.sleep(0.5)
    raise RuntimeError("remote browser server did not become healthy")


def download(url: str, dest: Path) -> None:
    req = urllib.request.Request(
        url, headers={"User-Agent": "linkbot-cloud-backend"}
    )
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    tmp.replace(dest)


def start_cloudflared(
    cf_bin: Path, seq: int
) -> tuple[subprocess.Popen, Path, str]:
    log_path = Path(f"/tmp/cloudflared-{seq}.log")
    fh = open(log_path, "wb")
    proc = subprocess.Popen(
        [
            str(cf_bin),
            "tunnel",
            "--url",
            f"http://127.0.0.1:{SERVER_PORT}",
            "--no-autoupdate",
            "--loglevel",
            "info",
        ],
        stdout=fh,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    fh.close()
    url = ""
    deadline = time.time() + 35
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        match = CF_URL_RE.search(text)
        if match:
            url = match.group(0)
            break
        time.sleep(0.5)
    if not url:
        try:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-400:]
        except OSError:
            tail = ""
        log("cloudflared log tail: " + tail.replace("\n", " | ")[-400:])
    return proc, log_path, url


def wait_tunnel_live(url: str, timeout: float = 45.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if probe_tunnel(url):
            return True
        time.sleep(2.0)
    return False


def publish_repo_tunnel(url: str) -> bool:
    """Commit tunnel.txt to this repo so Render can read the current URL.

    The public raw file is not spoofable (only repo writers can change it),
    unlike a public ntfy topic, and unique query strings bypass the raw CDN
    cache.  The browser server still requires the shared auth token.
    """
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not repo:
        return False
    path = f"/repos/{repo}/contents/tunnel.txt"
    try:
        sha = ""
        try:
            _, data = gh_request("GET", path + "?ref=main")
            if isinstance(data, dict):
                sha = str(data.get("sha") or "")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
        body = {
            "message": "tunnel: publish browser backend URL",
            "content": base64.b64encode((url + "\n").encode("utf-8")).decode("ascii"),
            "branch": "main",
        }
        if sha:
            body["sha"] = sha
        status, _ = gh_request("PUT", path, body)
        return status in (200, 201)
    except Exception as exc:  # noqa: BLE001
        log(f"tunnel.txt publish failed: {type(exc).__name__}: {str(exc)[:160]}")
        return False


def publish_ntfy(topic: str, url: str) -> bool:
    req = urllib.request.Request(
        f"https://ntfy.sh/{topic}",
        data=url.encode("utf-8"),
        method="POST",
        headers={
            "User-Agent": "linkbot-cloud-backend",
            "Title": "tunnel",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
            return 200 <= resp.status < 300
    except Exception as exc:  # noqa: BLE001
        log(f"ntfy publish failed: {type(exc).__name__}")
        return False


# --------------------------------------------------------------------------
# Main loop


def run_backend() -> int:
    token = os.environ.get("LINKBOT_REMOTE_TOKEN", "").strip()
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    selftest = os.environ.get("BACKEND_SELFTEST", "").strip() == "1"
    if not token:
        log("ERROR: LINKBOT_REMOTE_TOKEN secret is missing")
        return 2
    if not topic:
        log("ERROR: NTFY_TOPIC secret is missing")
        return 2

    if not selftest:
        heartbeat_commit()

    cf_bin = Path("/tmp/cloudflared")
    if not cf_bin.exists():
        log("downloading cloudflared...")
        download(CLOUDFLARED_URL, cf_bin)
        cf_bin.chmod(0o755)
        log("cloudflared downloaded")

    xvfb_proc, display = start_xvfb()
    env = dict(os.environ)
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "NTFY_TOPIC", "BACKEND_SELFTEST"):
        env.pop(key, None)
    env["DISPLAY"] = display
    env["LINKBOT_REMOTE_TOKEN"] = token
    env["PYTHONUNBUFFERED"] = "1"

    server_proc: subprocess.Popen | None = None
    cf_proc: subprocess.Popen | None = None
    try:
        server_proc = start_server(env)
        started = time.monotonic()
        cf_seq = 0
        cf_log = Path("/dev/null")
        current_url = ""
        tunnel_ready = False
        last_publish_ok = 0.0
        last_repo_url = ""
        last_repo_at = 0.0
        next_publish_at = 0.0
        last_probe = 0.0
        probe_failures = 0
        last_local_health = time.monotonic()
        handed_off = False
        handoff_at = 0.0
        selftest_done = False
        log(f"backend started (run window {RUN_SECONDS:.0f}s)")

        while True:
            now = time.monotonic()

            if xvfb_proc.poll() is not None:
                log("Xvfb exited; restarting")
                xvfb_proc, display = start_xvfb()
                env["DISPLAY"] = display
                if server_proc is not None:
                    stop_proc(server_proc)
                server_proc = start_server(env)

            if now - last_local_health >= 15.0:
                last_local_health = now
                if not probe_local():
                    log("local browser server unhealthy; restarting")
                    if server_proc is not None:
                        stop_proc(server_proc)
                    server_proc = start_server(env)

            if cf_proc is None or cf_proc.poll() is not None:
                if cf_proc is not None:
                    log(f"cloudflared exited rc={cf_proc.returncode}; restarting")
                cf_seq += 1
                cf_proc, cf_log, current_url = start_cloudflared(cf_bin, cf_seq)
                probe_failures = 0
                last_probe = 0.0
                next_publish_at = 0.0
                tunnel_ready = False
                if current_url:
                    log(f"cloudflared url: {current_url}")
                    if wait_tunnel_live(current_url, 45.0):
                        log("tunnel healthz reachable")
                        tunnel_ready = True
                    else:
                        log("tunnel not reachable yet; continuing to probe")
                else:
                    log(
                        "cloudflared did not print a tunnel URL "
                        f"(rc={cf_proc.poll()}); see {cf_log}"
                    )
                    if cf_proc.poll() is None:
                        stop_proc(cf_proc)
                    cf_proc = None
                    time.sleep(3.0)
                    continue

            now = time.monotonic()
            if current_url and now - last_probe >= PROBE_EVERY:
                last_probe = now
                if probe_tunnel(current_url):
                    if not tunnel_ready:
                        log("tunnel is reachable now")
                    probe_failures = 0
                    tunnel_ready = True
                else:
                    probe_failures += 1
                    log(f"tunnel probe failed ({probe_failures}/4)")
                    if probe_failures >= 4:
                        log("tunnel appears dead; restarting cloudflared")
                        if cf_proc is not None:
                            stop_proc(cf_proc)
                        cf_proc = None
                        current_url = ""
                        tunnel_ready = False
                        continue

            now = time.monotonic()
            if current_url and tunnel_ready and not handed_off and now >= next_publish_at:
                if current_url != last_repo_url or now - last_repo_at >= 1500.0:
                    if publish_repo_tunnel(current_url):
                        last_repo_url = current_url
                        last_repo_at = now
                repo_ok = current_url == last_repo_url
                ntfy_ok = publish_ntfy(topic, current_url)
                if repo_ok or ntfy_ok:
                    last_publish_ok = now
                    next_publish_at = now + PUBLISH_EVERY
                    log(
                        "published tunnel "
                        f"(repo={'ok' if repo_ok else 'no'} "
                        f"ntfy={'ok' if ntfy_ok else 'no'}) ({current_url})"
                    )
                else:
                    next_publish_at = now + 15.0

            elapsed = time.monotonic() - started
            if selftest and not selftest_done and elapsed >= 15.0:
                selftest_done = True
                ok = dispatch_successor()
                log(f"SELFTEST dispatch {'OK' if ok else 'FAILED'}")
                return 0 if ok else 3
            if not handed_off and elapsed >= RUN_SECONDS:
                ok = dispatch_successor()
                log(f"handoff dispatch {'OK' if ok else 'FAILED'}")
                handed_off = True
                handoff_at = time.monotonic()
            if handed_off and time.monotonic() - handoff_at >= HANDOFF_SECONDS:
                log(
                    f"handoff window finished "
                    f"(last publish {time.monotonic() - last_publish_ok:.0f}s ago); exiting"
                )
                return 0
            time.sleep(2.0)
    finally:
        stop_proc(cf_proc)
        stop_proc(server_proc)
        stop_proc(xvfb_proc)


def main() -> int:
    if "--check" in sys.argv:
        take, reason = should_take_over()
        log(f"gatekeeper: {'run' if take else 'skip'} ({reason})")
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a", encoding="utf-8") as fh:
                fh.write(f"should_run={'true' if take else 'false'}\n")
        return 0
    try:
        return run_backend()
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
