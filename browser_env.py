"""Shared browser/runtime environment helpers for Chromium workers.

Everything here is pure stdlib so both the bot process (``resolver.py``) and
the browser worker subprocesses (``gate_worker.py`` / ``vplink_worker.py``)
can import it without pulling in Playwright.

The helpers cover three Render-free-tier problems:

* **Finding Chromium** — Render's Python image has no system ``chromium`` on
  ``PATH``; Playwright keeps its bundled browser under ``/ms-playwright``.
* **512 MB RAM** — Docker/Render expose the container limit through cgroups,
  not ``/proc/meminfo``, so the bot needs a cgroup-aware memory check.
* **0.1 CPU / low RAM Chromium flags** — conservative cache/background trims
  when running on a small host (Turnstile-safe: no JS-heap/GPU/renderer flags).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

_MB = 1024.0 * 1024.0


def is_render_host() -> bool:
    """True inside a Render service (web service, background worker, ...)."""
    return bool(
        os.getenv("RENDER", "").strip()
        or os.getenv("RENDER_EXTERNAL_URL", "").strip()
        or os.getenv("RENDER_EXTERNAL_HOSTNAME", "").strip()
    )


def chromium_executable() -> str | None:
    """Return a usable full Chromium/Chrome binary path, if any.

    Order: explicit env override -> system Chromium on PATH -> Playwright's
    bundled Chromium (Docker / Render / normal pip installs).
    """
    for name in ("CHROMIUM_PATH", "LINKBOT_CHROMIUM", "LINKBOT_CHROMIUM_PATH"):
        raw = os.environ.get(name, "").strip()
        if raw and os.path.isfile(raw) and os.access(raw, os.X_OK):
            return raw

    for name in (
        "chromium-browser",
        "chromium",
        "google-chrome",
        "google-chrome-stable",
    ):
        exe = shutil.which(name)
        if exe:
            return exe

    roots: list[Path] = []
    raw_root = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if raw_root and raw_root != "0":
        roots.append(Path(raw_root))
    roots.extend(
        [
            Path("/ms-playwright"),
            Path.home() / ".cache" / "ms-playwright",
            Path("/root/.cache/ms-playwright"),
        ]
    )

    seen: set[str] = set()
    for root in roots:
        try:
            key = str(root)
            if key in seen or not root.is_dir():
                continue
            seen.add(key)
            for pattern in (
                "chromium-*/chrome-linux/chrome",
                "chromium-*/chrome-linux64/chrome",
            ):
                # Newest revision first.
                for match in sorted(root.glob(pattern), reverse=True):
                    if match.is_file() and os.access(match, os.X_OK):
                        return str(match)
        except OSError:
            continue
    return None


def _read_number(path: str) -> float | None:
    try:
        raw = Path(path).read_text(encoding="ascii").strip()
        return float(raw)
    except (OSError, ValueError):
        return None


def _cgroup_reclaimable_mb() -> float:
    """Reclaimable file cache from cgroup v2/v1 memory.stat (best-effort)."""
    for base in ("/sys/fs/cgroup", "/sys/fs/cgroup/memory"):
        try:
            text = (Path(base) / "memory.stat").read_text(encoding="ascii")
        except OSError:
            continue
        values: dict[str, float] = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            if parts[0] in ("inactive_file", "total_inactive_file", "cache"):
                try:
                    values[parts[0]] = float(parts[1]) / _MB
                except ValueError:
                    pass
        if "inactive_file" in values:
            return max(0.0, values["inactive_file"])
        if "total_inactive_file" in values:
            return max(0.0, values["total_inactive_file"])
        if "cache" in values:
            return max(0.0, values["cache"])
    return 0.0


def _cgroup_memory_mb() -> tuple[float | None, float | None]:
    """Return ``(limit_mb, available_mb)`` for the current cgroup, if limited."""
    limit: float | None = None
    used: float | None = None

    # cgroup v2: /sys/fs/cgroup/memory.max (may be "max" = unlimited)
    try:
        raw = Path("/sys/fs/cgroup/memory.max").read_text(encoding="ascii").strip()
    except OSError:
        raw = ""
    if raw and raw != "max":
        try:
            value = float(raw) / _MB
        except ValueError:
            value = 0.0
        if 0.0 < value < 1_000_000.0:
            limit = value
            cur = _read_number("/sys/fs/cgroup/memory.current")
            if cur is not None:
                used = cur / _MB

    # cgroup v1 fallback
    if limit is None:
        for base in ("/sys/fs/cgroup/memory", "/sys/fs/cgroup"):
            raw_limit = _read_number(f"{base}/memory.limit_in_bytes")
            if raw_limit is None:
                continue
            value = raw_limit / _MB
            if 0.0 < value < 1_000_000.0:
                limit = value
                usage = _read_number(f"{base}/memory.usage_in_bytes")
                if usage is not None:
                    used = usage / _MB
                break

    if limit is None:
        return None, None
    if used is None:
        return limit, None
    reclaimable = min(_cgroup_reclaimable_mb(), max(0.0, used))
    available = max(0.0, min(limit, limit - used + reclaimable))
    return limit, available


def memory_info_mb() -> tuple[float | None, float | None]:
    """Return ``(total_mb, available_mb)``, respecting container cgroup limits.

    ``/proc/meminfo`` inside Docker often reports the *host's* RAM, so the
    cgroup limit is applied on top of it.
    """
    total: float | None = None
    available: float | None = None
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1]) / 1024.0
                elif line.startswith("MemAvailable:"):
                    available = int(line.split()[1]) / 1024.0
    except (OSError, ValueError, IndexError):
        pass

    cg_limit, cg_available = _cgroup_memory_mb()
    if cg_limit is not None:
        total = min(total, cg_limit) if total is not None else cg_limit
    if cg_available is not None:
        available = (
            min(available, cg_available) if available is not None else cg_available
        )
    return total, available


def low_memory_mode() -> bool:
    """Whether to use Chromium flags that trade speed for lower RAM/CPU.

    Default: on for Render or hosts with <= ~1 GB effective RAM. Override with
    ``LINKBOT_CHROMIUM_LOW_MEM=1`` / ``=0``.
    """
    raw = os.environ.get("LINKBOT_CHROMIUM_LOW_MEM", "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    if is_render_host():
        return True
    total, _ = memory_info_mb()
    return total is not None and total <= 1100.0


def chromium_memory_flags() -> list[str]:
    """Benign Chromium switches for low-RAM/low-CPU hosts (Render free).

    Deliberately conservative: the memory savings here come from cache/extras
    trimming plus closing duplicate tabs in ``vplink_worker.py``.  Do NOT add
    flags that change the JS heap, GPU/WebGL, site isolation or renderer
    process model: testing showed Cloudflare Turnstile then stops issuing
    tokens (no API key can fix that).
    """
    if not low_memory_mode():
        return []
    flags = [
        "--disable-extensions",
        "--disable-sync",
        "--disable-default-apps",
        "--disable-translate",
        "--disable-component-update",
        "--disable-component-extensions-with-background-pages",
        "--disable-client-side-phishing-detection",
        "--disable-domain-reliability",
        "--disable-hang-monitor",
        "--disable-prompt-on-repost",
        "--disable-breakpad",
        "--disable-crash-reporter",
        "--no-zygote",
        "--enable-low-end-device-mode",
        "--disable-features=AudioServiceOutOfProcess,"
        "CalculateNativeWinOcclusion,Translate,BackForwardCache,"
        "AcceptCHFrame,MediaRouter,OptimizationHints,"
        "AutofillServerCommunication",
        "--metrics-recording-only",
        "--mute-audio",
        "--disk-cache-size=33554432",
        "--media-cache-size=1048576",
    ]
    # Escape hatch for tuning on a specific host, e.g.
    # LINKBOT_CHROMIUM_EXTRA_FLAGS="--single-process".
    extra = os.environ.get("LINKBOT_CHROMIUM_EXTRA_FLAGS", "").strip()
    if extra:
        flags.extend(extra.split())
    return flags


def process_tree_rss_mb(root_pid: int, marker: str = "") -> float:
    """Resident memory (MB) of Chromium processes.

    Sums every process whose ``/proc/<pid>/cmdline`` either descends from
    ``root_pid`` or contains ``marker`` (the unique ``--user-data-dir`` path).
    Chromium reparents its children, so the marker is the reliable part.
    Pure stdlib: works on Android/Termux and Render without psutil.
    """
    page_size = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    parents: dict[int, int] = {}
    rss_pages: dict[int, int] = {}
    cmdlines: dict[int, str] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 0.0
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        pss_kb = None
        try:
            with open(f"/proc/{pid}/smaps_rollup", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("Pss:"):
                        pss_kb = int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pss_kb = None
        if pss_kb is not None:
            # Store PSS as "pages" of 1 KiB so shared libraries are counted
            # once across the Chromium process tree.
            rss_pages[pid] = pss_kb
        else:
            try:
                with open(f"/proc/{pid}/statm", encoding="ascii") as fh:
                    rss_pages[pid] = int(fh.read().split()[1]) * page_size // 1024
            except (OSError, ValueError, IndexError):
                continue
        try:
            with open(f"/proc/{pid}/stat", encoding="ascii") as fh:
                stat = fh.read()
            parents[pid] = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            parents[pid] = 0
        if marker:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as fh:
                    cmdlines[pid] = fh.read().replace(b"\0", b" ").decode(
                        "utf-8", "replace"
                    )
            except OSError:
                pass

    def descends(pid: int) -> bool:
        seen = 0
        cur = pid
        while cur > 1 and seen < 64:
            if cur == root_pid:
                return True
            cur = parents.get(cur, 0)
            seen += 1
        return False

    total_kib = 0
    for pid in rss_pages:
        if descends(pid) or (marker and marker in cmdlines.get(pid, "")):
            total_kib += rss_pages[pid]
    return total_kib / 1024.0


def malloc_trim() -> None:
    """Ask glibc to return freed heap pages to the OS (best effort)."""
    try:
        import ctypes

        libc = ctypes.CDLL("libc.so.6")
        libc.malloc_trim(0)
    except Exception:  # noqa: BLE001 - not glibc / not supported
        pass


def chromium_max_rss_mb() -> float:
    """Abort threshold for the Chromium process tree (PSS).

    Explicit ``LINKBOT_CHROMIUM_MAX_MB`` wins (Render sets 340).  Otherwise a
    big host (phone / desktop with > 2 GB) gets a generous limit, while a
    small host keeps the conservative 420 MB.
    """
    raw = os.environ.get("LINKBOT_CHROMIUM_MAX_MB", "").strip()
    if raw:
        try:
            return float(raw)
        except ValueError:
            pass
    total, _available = memory_info_mb()
    if total is not None and total > 2000.0:
        return 1200.0
    return 420.0


def chromium_min_avail_mb() -> float:
    """Abort when the container has less free RAM than this (MB)."""
    raw = os.environ.get("LINKBOT_MIN_AVAIL_MB", "").strip()
    if raw:
        try:
            return float(raw)
        except ValueError:
            pass
    return 18.0
