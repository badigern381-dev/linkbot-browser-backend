"""Phone-side browser-worker server for the Render bot.

Render free has only 512 MB RAM, which is not enough for headed Chromium +
Turnstile.  This tiny HTTP server runs on the phone (lots of RAM, Jio IP) and
executes the existing ``gate_worker.py`` / ``vplink_worker.py`` on request from
the Render bot.

Run:
    LINKBOT_REMOTE_TOKEN=<secret> python remote_browser_server.py

The caller (``resolver.py`` on Render) posts::

    {"script": "vplink_worker.py", "url": "https://...", "timeout": 600}

Only localhost is bound; expose it with a tunnel (for example
``ssh -R 80:127.0.0.1:8899 nokey@localhost.run``).  Every request must carry
``X-Auth-Token``.  Only one browser runs at a time.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOKEN = os.environ.get("LINKBOT_REMOTE_TOKEN", "").strip()
ALLOWED_ENV = {
    "LINKBOT_WORKER_UA",
    "LINKBOT_WORKER_COOKIES",
    "LINKBOT_WORKER_REFERER",
    "LINKBOT_WORKER_PREVISIT",
    "GATE_WORKER_DEBUG",
    "VPLINK_WORKER_DEBUG",
}
ALLOWED_SCRIPTS = {
    "gate_worker.py",
    "vplink_worker.py",
    "nowshort_worker.py",
    "lksfy_worker.py",
}
LOCK = threading.Lock()
STATE: dict[str, object] = {
    "busy": False,
    "last": "",
    "last_stderr": "",
    "started": time.time(),
}
JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
JOB_SEQ = [0]


def _run_job(
    job_id: str,
    script: str,
    url: str,
    timeout: float,
    caller_env: dict,
    proxy: str,
) -> None:
    out_dir = tempfile.mkdtemp(prefix="linkbot-remote-")
    out = Path(out_dir) / "out.json"
    proc = None
    final = ""
    err = ""
    rc = None
    try:
        cmd = [sys.executable, str(ROOT / script), url, str(out)]
        if not os.environ.get("DISPLAY", "").strip() and shutil.which("xvfb-run"):
            cmd = ["xvfb-run", "-a", "-s", "-screen 0 1366x900x24"] + cmd
        env = dict(os.environ)
        env["LINKBOT_WORKER_TIMEOUT"] = str(max(15, int(timeout - 15)))
        for key, value in caller_env.items():
            if key in ALLOWED_ENV and isinstance(value, str):
                env[key] = value
        if proxy and script in ("nowshort_worker.py", "lksfy_worker.py"):
            env["LINKBOT_WORKER_PROXY"] = proxy
        err_path = Path(out_dir) / "stderr.log"
        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=err_fh,
                env=env,
                start_new_session=True,
            )
            try:
                proc.wait(timeout=timeout + 25.0)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
                proc.wait()
                rc = -1
        try:
            full_err = err_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            full_err = ""
        if rc == -1:
            err = "worker timeout"
        elif len(full_err) > 10000:
            err = full_err[:8000] + "\n...[trimmed]...\n" + full_err[-2000:]
        else:
            err = full_err
        if caller_env.get("GATE_WORKER_DEBUG") == "1" and full_err:
            try:
                debug_log = ROOT.parent / "phone_backend" / "remote_debug.log"
                with open(debug_log, "a", encoding="utf-8") as fh:
                    fh.write(
                        f"\n===== {time.strftime('%F %T')} {script} rc={rc} "
                        f"url_len={len(url)} =====\n{full_err[-20000:]}\n"
                    )
            except OSError:
                pass
        try:
            final = str(json.loads(out.read_text(encoding="utf-8")).get("url") or "")
        except (OSError, ValueError):
            final = ""
    except Exception as exc:  # noqa: BLE001
        rc = -1
        err = str(exc)[:300]
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
        with JOBS_LOCK:
            if job_id in JOBS:
                JOBS[job_id].update(
                    status="done", url=final, rc=rc, stderr=err[-10000:]
                )
        STATE["last"] = f"{script} rc={rc} at {time.strftime('%H:%M:%S')}"
        STATE["last_stderr"] = err[-800:]
        STATE["busy"] = False
        LOCK.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "LinkBotRemote/1.0"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        pass

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        if path == "/healthz":
            self._send(
                200,
                {
                    "status": "ok",
                    "busy": STATE["busy"],
                    "last": STATE["last"],
                    "last_stderr": STATE["last_stderr"],
                    "uptime_s": int(time.time() - float(STATE["started"])),
                },
            )
            return
        if path.startswith("/job/"):
            if self.headers.get("X-Auth-Token", "") != TOKEN:
                self._send(401, {"error": "unauthorized"})
                return
            job_id = path.rsplit("/", 1)[-1]
            with JOBS_LOCK:
                job = dict(JOBS.get(job_id) or {})
            if not job:
                self._send(404, {"error": "unknown job"})
                return
            self._send(200, job)
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?")[0] != "/solve":
            self._send(404, {"error": "not found"})
            return
        if not TOKEN or self.headers.get("X-Auth-Token", "") != TOKEN:
            self._send(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                raise ValueError("bad content length")
            data = json.loads(self.rfile.read(length))
            script = str(data.get("script") or "gate_worker.py")
            url = str(data.get("url") or "")
            timeout = float(data.get("timeout") or 600)
            caller_env = data.get("env") if isinstance(data.get("env"), dict) else {}
            proxy = str(data.get("proxy") or "").strip()
        except Exception as exc:  # noqa: BLE001
            self._send(400, {"error": f"bad request: {exc}"})
            return
        if script not in ALLOWED_SCRIPTS:
            self._send(400, {"error": "script not allowed"})
            return
        # Telegram caps messages at 4096 chars, so verification URLs are
        # routinely longer (the joined remainder can be ~5-10 KB).
        if not url.startswith(("http://", "https://")) or len(url) > 16384:
            self._send(400, {"error": "bad url"})
            return
        timeout = max(30.0, min(timeout, 900.0))
        if not LOCK.acquire(blocking=False):
            self._send(429, {"error": "busy"})
            return
        with JOBS_LOCK:
            JOB_SEQ[0] += 1
            job_id = f"job{JOB_SEQ[0]}"
            JOBS[job_id] = {"status": "running", "script": script}
            for stale in [k for k in JOBS if k != job_id][:-8]:
                JOBS.pop(stale, None)
        STATE["busy"] = True
        threading.Thread(
            target=_run_job,
            args=(job_id, script, url, timeout, caller_env, proxy),
            daemon=True,
        ).start()
        self._send(200, {"job": job_id, "status": "running"})

def main() -> None:
    if not TOKEN:
        raise SystemExit("LINKBOT_REMOTE_TOKEN is required")
    port = int(os.environ.get("LINKBOT_REMOTE_PORT", "8899") or 8899)
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"remote browser server listening on 127.0.0.1:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
