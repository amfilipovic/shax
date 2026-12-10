import argparse
import csv
import fnmatch
import functools
import hashlib
import io
import json
import multiprocessing
import os
import re
import signal
import sqlite3
import stat
import sys
import threading
import time
import unicodedata
from collections import defaultdict
from contextlib import nullcontext
from datetime import datetime, timezone

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, DownloadColumn, Progress, SpinnerColumn, TextColumn, TimeRemainingColumn, TransferSpeedColumn
from rich.table import Table
from rich.text import Text

OUT_TTY = sys.stdout.isatty()
c = Console(highlight=False) if OUT_TTY else Console(stderr=True, highlight=False)
VERSION = "1.0"

CHUNK_SIZE = 1024 * 1024
TINY_SIZE = 16 * 1024
HEAD_SIZE = 64 * 1024
POOL_MIN_FILES = 40000
PANEL_WIDTH = 70

EXIT_SUCCESS = 0
EXIT_FAILED = 1
EXIT_ERROR = 2

ALGOS = {
    "sha1": ("sha1", 40),
    "sha224": ("sha224", 56),
    "sha256": ("sha256", 64),
    "sha384": ("sha384", 96),
    "sha512": ("sha512", 128),
    "sha512-224": ("sha512_224", 56),
    "sha512-256": ("sha512_256", 64),
    "sha3-224": ("sha3_224", 56),
    "sha3-256": ("sha3_256", 64),
    "sha3-384": ("sha3_384", 96),
    "sha3-512": ("sha3_512", 128),
}
ALGO_BY_LENGTH = {40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}

JUNK_NAMES = {
    ".DS_Store", ".localized", ".Spotlight-V100", ".Trashes", ".fseventsd",
    ".TemporaryItems", ".DocumentRevisions-V100", ".VolumeIcon.icns",
    ".AppleDouble", ".AppleDB", ".AppleDesktop", ".apdisk",
    ".com.apple.timemachine.donotpresent", "Icon\r",
    "Thumbs.db", "ehthumbs.db", "desktop.ini", "$RECYCLE.BIN",
}
DEV_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".idea", ".vscode", ".gradle", ".terraform", ".next", ".nuxt", ".cache", ".eggs",
}

ALGO_NAMES = "|".join(sorted(ALGOS, key=len, reverse=True))
MANIFEST_NAME = re.compile(rf"^({ALGO_NAMES})sums?([._].*)?$", re.IGNORECASE | re.DOTALL)
SIDECAR_NAME = re.compile(rf"^.+\.({ALGO_NAMES})(sum)?$", re.IGNORECASE | re.DOTALL)
CHECKSUM_NAME = re.compile(rf"^(({ALGO_NAMES})sums?([._].*)?|.+\.({ALGO_NAMES})(sum)?)$", re.IGNORECASE | re.DOTALL)
GNU_LINE = re.compile(r"^(\\?)([0-9a-fA-F]{40,128}) [ *](.+)$")
BSD_LINE = re.compile(r"^(\\?)([A-Za-z0-9/_-]+) ?\((.+)\) = ([0-9a-fA-F]{40,128})$")
BARE_HASH = re.compile(r"^[0-9a-fA-F]{40,128}$")

OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
HAS_READV = hasattr(os, "readv")


def fail(msg):
    c.print(f"[red]Error:[/red] {msg}", soft_wrap=True)
    sys.exit(EXIT_ERROR)


def print_header(title, subtitle=""):
    body = f"[bold cyan]{title}[/bold cyan] [dim]v{VERSION}[/dim]"
    if subtitle:
        body += f"\n[dim]{subtitle}[/dim]"
    width = min(max(PANEL_WIDTH, len(Text.from_markup(subtitle).plain) + 4), max(PANEL_WIDTH, c.width))
    c.print(Panel(body, border_style="cyan", width=width, padding=(0, 1)))


def print_summary(title, rows):
    summary = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
    summary.add_column(style="dim", width=12)
    summary.add_column()
    for label, value in rows:
        summary.add_row(label, value)
    c.print(Panel(summary, title=f"[cyan]{title}[/cyan]", border_style="dim", title_align="left", width=PANEL_WIDTH))


def print_problems(problems, limit=15):
    for path, reason in problems[:limit]:
        c.print(f"  [red]✗[/red] Failed: {escape(shown(path))} [dim]({escape(reason)})[/dim]", soft_wrap=True)
    if len(problems) > limit:
        c.print(f"  [dim]... and {len(problems) - limit:,} more[/dim]")


def normalize_algo(name):
    s = name.strip().lower().replace("_", "-").replace("/", "-")
    s = "sha" + re.sub(r"^sha-?", "", s)
    return s if s in ALGOS else None


def resolve_algo(name):
    raw = name or os.environ.get("SHAX_ALGO") or "sha256"
    algo = normalize_algo(raw)
    if not algo:
        fail(f"Unknown algorithm '{escape(raw)}'. Choose from: {', '.join(ALGOS)}.")
    return algo


def make_hasher(algo):
    hname = ALGOS[algo][0]
    ctor = getattr(hashlib, hname, None)
    if ctor is None:
        try:
            hashlib.new(hname)
        except ValueError:
            fail(f"{algo} is not available in this Python build.")
        ctor = functools.partial(hashlib.new, hname)
    return ctor


def algo_from_filename(name):
    m = MANIFEST_NAME.match(name) or SIDECAR_NAME.match(name)
    return normalize_algo(m.group(1)) if m else None


def is_checksum_file(name):
    return CHECKSUM_NAME.match(name) is not None


def human_size(n):
    n = float(n)
    if n < 1000:
        return f"{int(n)} B"
    for unit in ["kB", "MB", "GB", "TB", "PB"]:
        n /= 1000
        if n < 1000 or unit == "PB":
            return f"{n:.1f} {unit}" if n >= 100 else f"{n:.2f} {unit}"


def human_time(seconds):
    if seconds < 0.001:
        return "<1ms"
    if seconds < 0.9995:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def parse_size(text):
    m = re.match(r"^\s*([0-9]*\.?[0-9]+)\s*([kmgtp]?)(i?)b?\s*$", text, re.IGNORECASE)
    if not m:
        fail(f"Cannot read size '{escape(text)}'. Examples: 500k, 10M, 2G.")
    base = 1024 if m.group(3) else 1000
    return int(float(m.group(1)) * base ** " kmgtp".index(m.group(2).lower() or " "))


def split_list(values):
    items = []
    for value in values or []:
        items += [v.strip() for v in value.split(",") if v.strip()]
    return items


def compile_globs(patterns):
    if not patterns:
        return None
    return re.compile("|".join(fnmatch.translate(p) for p in patterns), re.IGNORECASE)


def shown(path):
    if is_text(path):
        return path
    return path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def escape_name(path):
    if "\\" in path or "\n" in path or "\r" in path:
        return "\\", path.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return "", path


def unescape_name(path):
    return re.sub(r"\\([\\nr])", lambda m: {"\\": "\\", "n": "\n", "r": "\r"}[m.group(1)], path)


def format_line(algo, digest, path, tag):
    esc, name = escape_name(path)
    if tag:
        return f"{esc}{algo.upper()} ({name}) = {digest}"
    return f"{esc}{digest}  {name}"


def write_stdout(text):
    sys.stdout.buffer.write(text.encode("utf-8", "surrogateescape"))
    sys.stdout.buffer.flush()


def write_file(path, text):
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


def check_output(path, force):
    if os.path.isdir(path):
        fail(f"'{escape(path)}' is a directory.")
    if os.path.exists(path) and not force:
        fail(f"'{escape(path)}' already exists. Use [cyan]-f[/cyan] to overwrite.")
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        fail(f"Directory '{escape(parent)}' does not exist.")
    if not os.access(parent, os.W_OK):
        fail(f"Cannot write to '{escape(parent)}'.")


def save_output(path, text):
    try:
        write_file(path, text)
    except OSError as e:
        fail(f"Cannot write '{escape(path)}': {escape(e.strerror or str(e))}")


def absolute(path, cwd):
    return path if os.path.isabs(path) else os.path.normpath(os.path.join(cwd, path))


def add_timestamp(path, ts):
    if not ts:
        return path
    root, ext = os.path.splitext(path)
    return f"{root}{ts}{ext}"


def new_entry(path, st):
    return {"path": path, "size": st.st_size, "mtime_ns": st.st_mtime_ns, "ino": st.st_ino, "dev": st.st_dev, "digest": None, "error": None}


def new_filter(hidden=False, junk=False, dev=False, follow=False):
    return {
        "hidden": hidden, "junk": junk, "dev": dev, "follow": follow,
        "checksums": False, "include": None, "ignore": None, "exts": None,
        "depth": 0, "min_size": 0, "max_size": 0,
        "skipped": defaultdict(int),
    }


def is_skipped(flt, name, rel, is_dir):
    skipped = flt["skipped"]
    if not flt["junk"] and (name in JUNK_NAMES or name.startswith("._")):
        skipped["junk"] += 1
        return True
    if not flt["dev"]:
        if is_dir and (name in DEV_DIRS or name.endswith(".egg-info")):
            skipped["dev"] += 1
            return True
        if not is_dir and name.endswith((".pyc", ".pyo")):
            skipped["dev"] += 1
            return True
    if not flt["hidden"] and name.startswith("."):
        skipped["hidden"] += 1
        return True
    if not is_dir and not flt["checksums"] and is_checksum_file(name):
        skipped["checksum"] += 1
        return True
    if flt["ignore"] and (flt["ignore"].match(name) or flt["ignore"].match(rel)):
        skipped["ignored"] += 1
        return True
    if is_dir:
        return False
    if flt["exts"] and os.path.splitext(name)[1][1:].lower() not in flt["exts"]:
        return True
    if flt["include"] and not (flt["include"].match(name) or flt["include"].match(rel)):
        return True
    return False


def skipped_text(flt):
    labels = {"subdir": "subdirectories", "junk": "junk", "dev": "dev", "hidden": "hidden", "symlink": "symlinks", "checksum": "checksums", "ignored": "ignored"}
    total = sum(flt["skipped"].values())
    if not total:
        return ""
    return f"{total:,} ({', '.join(f'{labels[k]} {n:,}' for k, n in flt['skipped'].items() if n)})"


def walk(root, flt, problems):
    norm = os.path.normpath(root)
    prefix = "" if norm == "." else os.path.join(norm, "")
    seen_dirs = set()
    stack = [("", 1)]
    while stack:
        rel_dir, depth = stack.pop()
        dir_prefix = prefix + (rel_dir + "/" if rel_dir else "")
        try:
            with os.scandir(dir_prefix or ".") as it:
                items = sorted(it, key=lambda de: de.name)
        except OSError as e:
            problems.append((dir_prefix or ".", e.strerror or str(e)))
            continue
        subdirs = []
        for de in items:
            name = de.name
            rel = f"{rel_dir}/{name}" if rel_dir else name
            try:
                if de.is_symlink():
                    if not flt["follow"]:
                        flt["skipped"]["symlink"] += 1
                        continue
                    is_dir = de.is_dir()
                else:
                    is_dir = de.is_dir(follow_symlinks=False)
                if is_skipped(flt, name, rel, is_dir):
                    continue
                if is_dir:
                    if flt["depth"] and depth >= flt["depth"]:
                        flt["skipped"]["subdir"] += 1
                        continue
                    if flt["follow"]:
                        st = de.stat()
                        if (st.st_dev, st.st_ino) in seen_dirs:
                            continue
                        seen_dirs.add((st.st_dev, st.st_ino))
                    subdirs.append(rel)
                    continue
                st = de.stat(follow_symlinks=flt["follow"])
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size < flt["min_size"] or (flt["max_size"] and st.st_size > flt["max_size"]):
                    continue
                yield new_entry(dir_prefix + name, st)
            except OSError as e:
                problems.append((dir_prefix + name, e.strerror or str(e)))
        for sub in reversed(subdirs):
            stack.append((sub, depth + 1))


def collect(targets, flt, show):
    entries = []
    problems = []
    with (c.status("[cyan]Scanning...", spinner="dots") if show else nullcontext()) as status:
        for target in targets:
            try:
                st = os.stat(target)
            except OSError as e:
                problems.append((target, e.strerror or str(e)))
                continue
            if stat.S_ISDIR(st.st_mode):
                for entry in walk(target, flt, problems):
                    entries.append(entry)
                    if status and len(entries) % 1000 == 0:
                        status.update(f"[cyan]Scanning...[/cyan] [dim]{len(entries):,} files[/dim]")
            elif stat.S_ISREG(st.st_mode):
                entries.append(new_entry(os.path.normpath(target), st))
            else:
                problems.append((target, "Not a regular file"))
    if len(targets) > 1:
        cwd = os.getcwd()
        seen = set()
        unique = []
        for entry in entries:
            key = absolute(entry["path"], cwd)
            if key not in seen:
                seen.add(key)
                unique.append(entry)
        entries = unique
    entries.sort(key=lambda e: e["path"])
    return entries, problems


def hash_stream(fd, state, wid, buf, view):
    h = state["ctor"]()
    tally = state["tally"]
    stop = state["stop"]
    if HAS_READV:
        bufs = [buf]
        while True:
            n = os.readv(fd, bufs)
            if n == CHUNK_SIZE:
                h.update(buf)
            elif n:
                h.update(view[:n])
            else:
                break
            tally[wid] += n
            if stop.is_set():
                return None
    else:
        while True:
            data = os.read(fd, CHUNK_SIZE)
            if not data:
                break
            h.update(data)
            tally[wid] += len(data)
            if stop.is_set():
                return None
    return h.hexdigest()


def hash_tiny(path, size, ctor):
    fd = os.open(path, OPEN_FLAGS)
    try:
        data = os.read(fd, size + 1)
        if len(data) > size:
            parts = [data]
            while True:
                more = os.read(fd, CHUNK_SIZE)
                if not more:
                    break
                parts.append(more)
            data = b"".join(parts)
    finally:
        os.close(fd)
    return ctor(data).hexdigest(), len(data)


def hash_worker(state, wid):
    entries = state["entries"]
    head = state["head"]
    buf = bytearray(CHUNK_SIZE)
    view = memoryview(buf)
    while not state["stop"].is_set():
        with state["lock"]:
            i = next(state["queue"], None)
        if i is None:
            return
        entry = entries[i]
        try:
            fd = os.open(entry["path"], OPEN_FLAGS)
            try:
                if head:
                    data = os.read(fd, head)
                    state["tally"][wid] += len(data)
                    digest = state["ctor"](data).hexdigest()
                else:
                    before = os.fstat(fd)
                    digest = hash_stream(fd, state, wid, buf, view)
                    if digest is None:
                        return
                    after = os.fstat(fd)
                    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
                        entry["unstable"] = True
                    entry["size"], entry["mtime_ns"], entry["ino"] = after.st_size, after.st_mtime_ns, after.st_ino
            finally:
                os.close(fd)
            entry["digest"] = digest
        except OSError as e:
            entry["error"] = e.strerror or str(e)
        except Exception as e:
            entry["error"] = repr(e)
        state["finished"][wid] += 1


def tiny_worker(state):
    entries = state["entries"]
    slot = state["tiny_slot"]
    for i in state["tiny"]:
        if state["stop"].is_set():
            return
        entry = entries[i]
        if entry["digest"] is not None or entry["error"] is not None:
            continue
        try:
            digest, n = hash_tiny(entry["path"], entry["size"], state["ctor"])
            if n != entry["size"]:
                entry["unstable"] = True
            state["tally"][slot] += n
            entry["digest"] = digest
        except OSError as e:
            entry["error"] = e.strerror or str(e)
        except Exception as e:
            entry["error"] = repr(e)
        state["finished"][slot] += 1


def pool_init():
    signal.signal(signal.SIGINT, signal.SIG_IGN)


def pool_batch(job):
    start, hname, paths, sizes = job
    ctor = getattr(hashlib, hname, None) or functools.partial(hashlib.new, hname)
    results = []
    for path, size in zip(paths, sizes):
        try:
            digest, n = hash_tiny(path, size, ctor)
            results.append((digest, None, n))
        except OSError as e:
            results.append((None, e.strerror or str(e), 0))
    return start, results


def pool_worker(state):
    entries = state["entries"]
    tiny = state["tiny"]
    slot = state["tiny_slot"]
    batch = 512
    pool = None
    try:
        hname = state["ctor"]().name
        procs = max(2, min(state["jobs"], len(tiny) // 4000))
        pool = multiprocessing.get_context("spawn").Pool(procs, initializer=pool_init)
        work = (
            (k, hname, [entries[i]["path"] for i in tiny[k:k + batch]], [entries[i]["size"] for i in tiny[k:k + batch]])
            for k in range(0, len(tiny), batch)
        )
        for k, results in pool.imap_unordered(pool_batch, work):
            if state["stop"].is_set():
                return
            done_bytes = 0
            for i, (digest, error, n) in zip(tiny[k:k + batch], results):
                entry = entries[i]
                if digest is None:
                    entry["error"] = error
                else:
                    if n != entry["size"]:
                        entry["unstable"] = True
                    done_bytes += n
                    entry["digest"] = digest
            state["tally"][slot] += done_bytes
            state["finished"][slot] += len(results)
    except Exception:
        pass
    finally:
        if pool is not None:
            pool.terminate()
            pool.join()
    tiny_worker(state)


def run_hashing(entries, ctor, jobs, show, label="Hashing", on_ready=None, head=0):
    todo = [i for i, e in enumerate(entries) if e["digest"] is None and e["error"] is None]
    total = len(entries)
    if not todo:
        if on_ready and entries:
            on_ready(entries)
        return 0, 0, 0.0

    # Below TINY_SIZE threads only fight over the GIL, so those files get one thread or a process pool.
    if head or jobs == 1:
        big, tiny = todo, []
    else:
        big = [i for i in todo if entries[i]["size"] >= TINY_SIZE]
        tiny = [i for i in todo if entries[i]["size"] < TINY_SIZE]
    todo_bytes = sum(min(entries[i]["size"], head) if head else entries[i]["size"] for i in todo)
    workers = max(1, min(jobs, len(big))) if big else 0

    state = {
        "entries": entries, "ctor": ctor, "head": head, "jobs": jobs,
        "queue": iter(big), "lock": threading.Lock(), "stop": threading.Event(),
        "tiny": tiny, "tiny_slot": workers,
        "tally": [0] * (workers + 1), "finished": [0] * (workers + 1),
    }
    threads = [threading.Thread(target=hash_worker, args=(state, w), daemon=True) for w in range(workers)]
    if tiny:
        use_pool = len(tiny) >= POOL_MIN_FILES and not os.environ.get("SHAX_NO_PROCS")
        threads.append(threading.Thread(target=pool_worker if use_pool else tiny_worker, args=(state,), daemon=True))

    start_time = time.monotonic()
    for t in threads:
        t.start()

    progress = None
    task = None
    ptr = 0
    nap = 0.0005
    try:
        while True:
            alive = any(t.is_alive() for t in threads)
            first = ptr
            while ptr < total and (entries[ptr]["digest"] is not None or entries[ptr]["error"] is not None):
                ptr += 1
            if on_ready and ptr > first:
                on_ready(entries[first:ptr])
            if progress is not None:
                progress.update(task, completed=sum(state["tally"]), files=f"{sum(state['finished']):,}/{len(todo):,} files")
            elif show and alive and time.monotonic() - start_time > 0.25:
                progress = Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(bar_width=None),
                    DownloadColumn(),
                    TransferSpeedColumn(),
                    TimeRemainingColumn(compact=True),
                    TextColumn("[dim]{task.fields[files]}[/dim]"),
                    console=c, transient=True,
                )
                task = progress.add_task(f"[cyan]{label}...", total=todo_bytes or 1, files="")
                progress.start()
            if not alive:
                break
            time.sleep(nap)
            nap = min(0.02, nap * 1.5)
    finally:
        state["stop"].set()
        for t in threads:
            t.join()
        if progress is not None:
            progress.stop()

    return sum(state["finished"]), sum(state["tally"]), time.monotonic() - start_time


def cache_path():
    if os.environ.get("SHAX_CACHE"):
        return os.environ["SHAX_CACHE"]
    if sys.platform == "darwin":
        base = "~/Library/Caches"
    elif os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "~")
    else:
        base = os.environ.get("XDG_CACHE_HOME", "~/.cache")
    return os.path.join(os.path.expanduser(base), "shax", "hashes.db")


def open_cache(enabled=True):
    if not enabled:
        return None
    try:
        path = cache_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        db = sqlite3.connect(path, timeout=3)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute(
            "CREATE TABLE IF NOT EXISTS hashes (path TEXT NOT NULL, algo TEXT NOT NULL, size INTEGER, "
            "mtime_ns INTEGER, ino INTEGER, digest TEXT, PRIMARY KEY (path, algo)) WITHOUT ROWID"
        )
        return db
    except (sqlite3.Error, OSError):
        return None


def is_text(path):
    try:
        path.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def cache_lookup(db, entries, algo):
    cwd = os.getcwd()
    hits = 0
    entries = [e for e in entries if is_text(e["path"])]
    try:
        for i in range(0, len(entries), 500):
            chunk = {absolute(e["path"], cwd): e for e in entries[i:i + 500]}
            marks = ",".join("?" * len(chunk))
            rows = db.execute(f"SELECT path, size, mtime_ns, ino, digest FROM hashes WHERE algo = ? AND path IN ({marks})", [algo, *chunk])
            for path, size, mtime_ns, ino, digest in rows:
                entry = chunk[path]
                if entry["size"] == size and entry["mtime_ns"] == mtime_ns and entry["ino"] == ino:
                    entry["digest"] = digest
                    entry["cached"] = True
                    hits += 1
    except (sqlite3.Error, UnicodeError):
        pass
    return hits


def cache_store(db, entries, algo):
    cwd = os.getcwd()
    recent = time.time_ns() - 2_000_000_000   # a file written this instant could change again within the same timestamp
    rows = [
        (absolute(e["path"], cwd), algo, e["size"], e["mtime_ns"], e["ino"], e["digest"])
        for e in entries
        if e["digest"] and not e.get("cached") and not e.get("unstable") and e["mtime_ns"] < recent and is_text(e["path"])
    ]
    if not rows:
        return
    try:
        with db:
            db.executemany("INSERT OR REPLACE INTO hashes VALUES (?,?,?,?,?,?)", rows)
    except (sqlite3.Error, UnicodeError):
        pass


def parse_expected(text, user_algo, algo):
    value = text.strip()
    if ":" in value:
        prefix, value = value.split(":", 1)
        algo = normalize_algo(prefix)
        if not algo:
            fail(f"Unknown algorithm prefix '{escape(prefix)}' in --check.")
    value = value.strip().lower()
    if not BARE_HASH.match(value):
        fail("--check requires a hex SHA digest.")
    if len(value) != ALGOS[algo][1]:
        guess = ALGO_BY_LENGTH.get(len(value))
        if not guess or (user_algo and ":" not in text):
            fail(f"Digest is {len(value)} hex characters, which does not fit {algo}.")
        algo = guess
    return value, algo


def print_lines(batch, algo, tag):
    if OUT_TTY:
        lines = []
        for entry in batch:
            if not entry["digest"]:
                continue
            if tag:
                lines.append(escape(format_line(algo, entry["digest"], shown(entry["path"]), True)))
            else:
                esc, name = escape_name(shown(entry["path"]))
                lines.append(f"[cyan]{esc}{entry['digest']}[/cyan]  {escape(name)}")
        if lines:
            c.print("\n".join(lines), soft_wrap=True)
    else:
        write_stdout("".join(format_line(algo, e["digest"], e["path"], tag) + "\n" for e in batch if e["digest"]))


def iso_time(mtime_ns):
    return datetime.fromtimestamp(mtime_ns / 1e9, tz=timezone.utc).isoformat(timespec="seconds")


def run_hash(args):
    parser = argparse.ArgumentParser(prog="shax", add_help=False)
    parser.add_argument("targets", nargs="*")
    parser.add_argument("-a", "--algo")
    parser.add_argument("-r", "--recursive", action="store_true")
    parser.add_argument("-d", "--depth", type=int, default=0)
    parser.add_argument("-m", "--manifest", action="store_true")
    parser.add_argument("-o", "--output", metavar="FILE")
    parser.add_argument("-s", "--sidecar", action="store_true")
    parser.add_argument("-c", "--check", metavar="HASH")
    parser.add_argument("-f", "--force", action="store_true")
    parser.add_argument("-t", "--timestamp", action="store_true")
    parser.add_argument("-p", "--print", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("-H", "--hidden", action="store_true")
    parser.add_argument("-L", "--follow", action="store_true")
    parser.add_argument("-A", "--all", action="store_true")
    parser.add_argument("--junk", action="store_true")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--ext", action="append")
    parser.add_argument("--include", action="append")
    parser.add_argument("--ignore", action="append")
    parser.add_argument("--min-size")
    parser.add_argument("--max-size")
    parser.add_argument("--json", metavar="FILE")
    parser.add_argument("--csv", metavar="FILE")
    parser.add_argument("--tag", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-cache", action="store_true")
    opts, unknown = parser.parse_known_args(args)

    if unknown:
        fail(f"Unknown option: {escape(unknown[0])}")
    if opts.jobs < 1:
        fail("--jobs requires a positive integer.")

    algo = resolve_algo(opts.algo)
    expected = None
    if opts.check:
        expected, algo = parse_expected(opts.check, opts.algo, algo)
    ctor = make_hasher(algo)

    targets = opts.targets or ["."]
    if targets == ["-"]:
        h = ctor()
        while True:
            data = sys.stdin.buffer.read(CHUNK_SIZE)
            if not data:
                break
            h.update(data)
        write_stdout(format_line(algo, h.hexdigest(), "-", opts.tag) + "\n")
        sys.exit(EXIT_SUCCESS)

    flt = new_filter(opts.hidden or opts.all, opts.junk or opts.all, opts.dev or opts.all, opts.follow)
    flt["include"] = compile_globs(split_list(opts.include))
    flt["ignore"] = compile_globs(split_list(opts.ignore))
    flt["exts"] = {x.lower().lstrip(".") for x in split_list(opts.ext)} or None
    flt["depth"] = opts.depth if opts.depth > 0 else (0 if opts.recursive else 1)
    flt["min_size"] = parse_size(opts.min_size) if opts.min_size else 0
    flt["max_size"] = parse_size(opts.max_size) if opts.max_size else 0

    ts = f"_{datetime.now().strftime('%Y%m%d-%H%M%S')}" if opts.timestamp else ""
    manifest = None
    if opts.output:
        manifest = add_timestamp(opts.output, ts)
    elif opts.manifest:
        home = targets[0] if len(targets) == 1 and os.path.isdir(targets[0]) else "."
        manifest = os.path.normpath(os.path.join(home, algo.upper() + "SUMS" + ts))
    json_file = add_timestamp(opts.json, ts) if opts.json and opts.json != "-" else opts.json
    csv_file = add_timestamp(opts.csv, ts) if opts.csv and opts.csv != "-" else opts.csv

    if json_file == "-" and csv_file == "-":
        fail("Only one of --json and --csv can be written to stdout.")
    if not opts.dry_run:
        for out in [manifest, json_file, csv_file]:
            if out and out != "-":
                check_output(out, opts.force)

    single = len(targets) == 1 and os.path.isfile(targets[0])
    stdout_sink = json_file == "-" or csv_file == "-"
    any_sink = bool(manifest or opts.sidecar or json_file or csv_file)
    listing = (opts.print or not any_sink) and not opts.quiet and not stdout_sink and expected is None
    plain = single and not any_sink and not opts.dry_run
    show = c.is_terminal and not plain

    if show:
        where = ", ".join(targets) if len(targets) <= 3 else f"{len(targets)} targets"
        mode = "  ·  recursive" if flt["depth"] != 1 else ""
        print_header("shax", f"{algo}  ·  {escape(where)}{mode}  ·  {opts.jobs} worker{'s' if opts.jobs != 1 else ''}")

    start_time = time.monotonic()
    cwd = os.getcwd()
    entries, problems = collect(targets, flt, show)
    outputs = {absolute(p, cwd) for p in [manifest, json_file, csv_file] if p and p != "-"}
    if outputs:
        entries = [e for e in entries if absolute(e["path"], cwd) not in outputs]

    if expected is not None and len(entries) != 1:
        fail("--check compares one file with one digest. Provide exactly one file.")

    if not entries:
        print_problems(problems)
        skipped = skipped_text(flt)
        c.print("[yellow]Nothing to hash.[/yellow]" + (f" [dim]Skipped: {skipped}[/dim]" if skipped else ""))
        if flt["skipped"]["subdir"]:
            c.print("Use [cyan]-r[/cyan] to search subdirectories.")
        sys.exit(EXIT_ERROR if problems else EXIT_SUCCESS)

    db = open_cache(not opts.no_cache and not os.environ.get("SHAX_NO_CACHE") and expected is None)
    hits = cache_lookup(db, entries, algo) if db else 0

    if opts.dry_run:
        if db:
            db.close()
        if not opts.quiet:
            if OUT_TTY:
                for entry in entries:
                    state = "cached" if entry.get("cached") else human_size(entry["size"])
                    c.print(f"[cyan]→[/cyan] [DRY-RUN] {escape(shown(entry['path']))} [dim]({state})[/dim]", soft_wrap=True)
            else:
                write_stdout("".join(e["path"] + "\n" for e in entries))
        print_problems(problems)
        if c.is_terminal:
            rows = [
                ("Would hash", f"[green]{len(entries) - hits:,}[/green]"),
                ("Cached", f"[cyan]{hits:,}[/cyan]"),
                ("Size", human_size(sum(e["size"] for e in entries))),
            ]
            if skipped_text(flt):
                rows.append(("Skipped", f"[yellow]{skipped_text(flt)}[/yellow]"))
            print_summary(f"shax · {algo} · dry run", rows)
        sys.exit(EXIT_SUCCESS)

    try:
        _, hashed_bytes, hash_seconds = run_hashing(
            entries, ctor, opts.jobs, show,
            on_ready=(lambda batch: print_lines(batch, algo, opts.tag)) if listing else None
        )
    finally:
        if db:
            cache_store(db, entries, algo)
            db.close()

    done = [e for e in entries if e["digest"]]
    failed = problems + [(e["path"], e["error"]) for e in entries if e["error"]]
    unstable = [(e["path"], "Changed while being read") for e in entries if e.get("unstable")]
    written = []

    if manifest:
        inside = os.path.join(os.path.dirname(absolute(manifest, cwd)), "")
        lines = []
        for entry in done:
            full = absolute(entry["path"], cwd)
            lines.append((full[len(inside):] if full.startswith(inside) else full, entry["digest"]))
        lines.sort()
        save_output(manifest, "".join(format_line(algo, d, p, opts.tag) + "\n" for p, d in lines))
        written.append(("Manifest", manifest))

    if opts.sidecar:
        created = 0
        current = 0
        existing = 0
        for entry in done:
            side = f"{entry['path']}{ts}.{algo}"
            body = format_line(algo, entry["digest"], os.path.basename(entry["path"]), opts.tag) + "\n"
            try:
                if os.path.exists(side):
                    with open(side, encoding="utf-8", errors="surrogateescape") as f:
                        if f.read() == body:
                            current += 1
                            continue
                    if not opts.force:
                        existing += 1
                        if not opts.quiet:
                            c.print(f"[yellow]→[/yellow] Skipped (exists, use -f): {escape(shown(side))}", soft_wrap=True)
                        continue
                write_file(side, body)
                created += 1
            except OSError as e:
                failed.append((side, e.strerror or str(e)))
        text = f"{created:,} written"
        if current:
            text += f", {current:,} up to date"
        if existing:
            text += f", [yellow]{existing:,} skipped (exist)[/yellow]"
        written.append(("Sidecars", text))

    if json_file:
        doc = {
            "tool": "shax",
            "version": VERSION,
            "algorithm": algo,
            "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "count": len(done),
            "bytes": sum(e["size"] for e in done),
            "files": [
                {"path": shown(e["path"]), "hash": e["digest"], "size": e["size"], "mtime": iso_time(e["mtime_ns"])}
                for e in done
            ],
        }
        text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if json_file == "-":
            write_stdout(text)
        else:
            save_output(json_file, text)
            written.append(("JSON", json_file))

    if csv_file:
        out = io.StringIO(newline="")
        writer = csv.writer(out)
        writer.writerow(["path", "size", "mtime", "algorithm", "hash"])
        for e in done:
            writer.writerow([shown(e["path"]), e["size"], iso_time(e["mtime_ns"]), algo, e["digest"]])
        if csv_file == "-":
            write_stdout(out.getvalue())
        else:
            save_output(csv_file, out.getvalue())
            written.append(("CSV", csv_file))

    code = EXIT_ERROR if failed else EXIT_SUCCESS

    if expected is not None:
        entry = entries[0]
        if entry["digest"] == expected:
            c.print(f"[green]✓[/green] Match: {escape(shown(entry['path']))} [dim]({algo})[/dim]", soft_wrap=True)
        elif entry["digest"]:
            c.print(f"[red]✗[/red] Mismatch: {escape(shown(entry['path']))} [dim]({algo})[/dim]", soft_wrap=True)
            c.print(f"  [dim]Expected:[/dim] [green]{expected}[/green]", soft_wrap=True)
            c.print(f"  [dim]Actual:[/dim]   [red]{entry['digest']}[/red]", soft_wrap=True)
            code = EXIT_FAILED

    print_problems(failed)
    for path, reason in unstable:
        c.print(f"  [yellow]→[/yellow] {reason}: {escape(shown(path))}", soft_wrap=True)

    if show and expected is None:
        rows = [("Hashed", f"[green]{len(done) - hits:,}[/green]")]
        if hits:
            rows.append(("Cached", f"[cyan]{hits:,}[/cyan]"))
        if skipped_text(flt):
            rows.append(("Skipped", f"[yellow]{skipped_text(flt)}[/yellow]"))
        rows.append(("Failed", f"[red]{len(failed):,}[/red]"))
        rows.append(("Size", human_size(sum(e["size"] for e in done))))
        rows.append(("Time", f"[cyan]{human_time(time.monotonic() - start_time)}[/cyan]"))
        if hashed_bytes and hash_seconds > 0.05:
            rows.append(("Speed", f"{human_size(hashed_bytes / hash_seconds)}/s"))
        for label, value in written:
            rows.append((label, value if label == "Sidecars" else f"[dim]{escape(value)}[/dim]"))
        print_summary(f"shax · {algo}", rows)

    sys.exit(code)


def parse_checksum_file(path, forced):
    name = os.path.basename(path)
    from_name = algo_from_filename(name)
    is_side = bool(SIDECAR_NAME.match(name))
    items = []
    malformed = 0
    with open(path, encoding="utf-8-sig", errors="surrogateescape") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if not line.strip() or line.startswith("#"):
                continue
            algo = None
            m = BSD_LINE.match(line)
            if m:
                esc, tag, target, digest = m.groups()
                algo = normalize_algo(tag)
                if not algo:
                    malformed += 1
                    continue
            else:
                m = GNU_LINE.match(line)
                if m:
                    esc, digest, target = m.groups()
                elif BARE_HASH.match(line.strip()) and is_side:
                    esc, digest, target = "", line.strip(), name.rsplit(".", 1)[0]
                else:
                    malformed += 1
                    continue
            if esc:
                target = unescape_name(target)
            digest = digest.lower()
            algo = algo or forced or from_name
            if not algo or ALGOS[algo][1] != len(digest):
                algo = ALGO_BY_LENGTH.get(len(digest))
            if not algo:
                malformed += 1
                continue
            items.append((algo, digest, target))
    sidecar = is_side and len(items) == 1 and name.startswith(os.path.basename(items[0][2]))
    return items, malformed, sidecar


def run_verify(args):
    parser = argparse.ArgumentParser(prog="shax verify", add_help=False)
    parser.add_argument("targets", nargs="*")
    parser.add_argument("-a", "--algo")
    parser.add_argument("-r", "--recursive", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("-H", "--hidden", action="store_true")
    parser.add_argument("-L", "--follow", action="store_true")
    parser.add_argument("-A", "--all", action="store_true")
    parser.add_argument("--junk", action="store_true")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--no-new", action="store_true")
    parser.add_argument("--strict", action="store_true")
    opts, unknown = parser.parse_known_args(args)

    if unknown:
        fail(f"Unknown option: {escape(unknown[0])}")
    if opts.jobs < 1:
        fail("--jobs requires a positive integer.")

    forced = resolve_algo(opts.algo) if opts.algo else None
    show = c.is_terminal
    targets = opts.targets or ["."]
    start_time = time.monotonic()

    if show:
        where = ", ".join(targets) if len(targets) <= 3 else f"{len(targets)} targets"
        print_header("shax verify", escape(where) + ("  ·  recursive" if opts.recursive else ""))

    sources = []
    problems = []
    finder = new_filter(opts.hidden or opts.all, opts.junk or opts.all, opts.dev or opts.all, opts.follow)
    finder["checksums"] = True
    finder["depth"] = 0 if opts.recursive else 1
    finder["include"] = CHECKSUM_NAME
    for target in targets:
        if os.path.isdir(target):
            sources += [e["path"] for e in walk(target, finder, problems)]
        elif os.path.isfile(target):
            sources.append(target)
        else:
            problems.append((target, "No such file or directory"))

    if not sources:
        print_problems(problems)
        c.print("[yellow]No checksum files found.[/yellow] Create a manifest first with [cyan]shax -m[/cyan].")
        sys.exit(EXIT_ERROR)

    entries = []
    missing = []
    malformed = 0
    seen = set()
    listed = set()
    roots = []
    for source in sources:
        try:
            items, bad, sidecar = parse_checksum_file(source, forced)
        except OSError as e:
            problems.append((source, e.strerror or str(e)))
            continue
        malformed += bad
        base = os.path.dirname(source)
        local = all(not os.path.isabs(t) and not os.path.normpath(t).startswith("..") for _, _, t in items)
        if items and local and not sidecar:
            deep = any(os.sep in os.path.normpath(t) for _, _, t in items)
            roots.append((base or ".", deep))
        for algo, digest, target in items:
            path = os.path.normpath(os.path.join(base, target))
            listed.add(unicodedata.normalize("NFC", path))
            if (path, algo, digest) in seen:
                continue
            seen.add((path, algo, digest))
            try:
                st = os.stat(path)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError("Not a regular file")
            except FileNotFoundError:
                missing.append(path)
                continue
            except OSError as e:
                problems.append((path, e.strerror or str(e)))
                continue
            entry = new_entry(path, st)
            entry["expected"] = digest
            entry["algo"] = algo
            entries.append(entry)

    if not entries and not missing and not problems:
        c.print("[yellow]No checksum lines found.[/yellow] The given files do not look like SHA checksum files.")
        sys.exit(EXIT_ERROR)

    # Verification always reads the data; the cache is never used here.
    groups = defaultdict(list)
    for entry in entries:
        groups[entry["algo"]].append(entry)
    verified_bytes = 0
    for algo, group in groups.items():
        _, nbytes, _ = run_hashing(group, make_hasher(algo), opts.jobs, show, label="Verifying")
        verified_bytes += nbytes

    ok = [e for e in entries if e["digest"] and e["digest"] == e["expected"]]
    changed = [e for e in entries if e["digest"] and e["digest"] != e["expected"]]
    problems += [(e["path"], e["error"]) for e in entries if e["error"]]

    new = []
    if roots and not opts.no_new:
        flt = new_filter(opts.hidden or opts.all, opts.junk or opts.all, opts.dev or opts.all, opts.follow)
        found = set()
        for root, deep in dict.fromkeys(roots):
            flt["depth"] = 0 if deep else 1   # a manifest made without -r only covers its own directory
            for entry in walk(root, flt, problems):
                if unicodedata.normalize("NFC", entry["path"]) not in listed and entry["path"] not in found:
                    found.add(entry["path"])
                    new.append(entry["path"])
        new.sort()

    report = []
    if opts.verbose:
        report += [("OK", "[green]✓[/green] OK", e["path"]) for e in ok]
    report += [("CHANGED", "[red]✗[/red] Changed", e["path"]) for e in changed]
    report += [("MISSING", "[yellow]→[/yellow] Missing", p) for p in missing]
    limit = 20 if OUT_TTY and not opts.verbose else len(new)
    report += [("NEW", "[cyan]→[/cyan] New", p) for p in new[:limit]]
    if not opts.quiet:
        if OUT_TTY:
            for _, label, path in report:
                c.print(f"{label}: {escape(shown(path))}", soft_wrap=True)
            if len(new) > limit:
                c.print(f"  [dim]... and {len(new) - limit:,} more new files (use -v to list all)[/dim]")
        else:
            write_stdout("".join(f"{status:<8} {path}\n" for status, _, path in report))
    print_problems(problems)

    if show:
        rows = [
            ("Verified", f"[green]{len(ok):,}[/green]"),
            ("Changed", f"[red]{len(changed):,}[/red]"),
            ("Missing", f"[yellow]{len(missing):,}[/yellow]"),
        ]
        if not opts.no_new:
            rows.append(("New", f"[cyan]{len(new):,}[/cyan]"))
        rows.append(("Failed", f"[red]{len(problems):,}[/red]"))
        rows.append(("Size", human_size(verified_bytes)))
        rows.append(("Time", f"[cyan]{human_time(time.monotonic() - start_time)}[/cyan]"))
        rows.append(("Sources", f"[dim]{len(sources):,} checksum file{'s' if len(sources) != 1 else ''}" + (f", {malformed:,} unreadable lines" if malformed else "") + "[/dim]"))
        print_summary("shax verify", rows)

    if changed or missing or (opts.strict and new):
        sys.exit(EXIT_FAILED)
    sys.exit(EXIT_ERROR if problems else EXIT_SUCCESS)


def run_dupes(args):
    parser = argparse.ArgumentParser(prog="shax dupes", add_help=False)
    parser.add_argument("targets", nargs="*")
    parser.add_argument("-a", "--algo")
    parser.add_argument("-r", "--recursive", action="store_true")
    parser.add_argument("-d", "--depth", type=int, default=0)
    parser.add_argument("-f", "--force", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("-H", "--hidden", action="store_true")
    parser.add_argument("-L", "--follow", action="store_true")
    parser.add_argument("-A", "--all", action="store_true")
    parser.add_argument("--junk", action="store_true")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--ext", action="append")
    parser.add_argument("--include", action="append")
    parser.add_argument("--ignore", action="append")
    parser.add_argument("--min-size")
    parser.add_argument("--max-size")
    parser.add_argument("--json", metavar="FILE")
    parser.add_argument("--no-cache", action="store_true")
    opts, unknown = parser.parse_known_args(args)

    if unknown:
        fail(f"Unknown option: {escape(unknown[0])}")
    if opts.jobs < 1:
        fail("--jobs requires a positive integer.")
    if opts.json and opts.json != "-":
        check_output(opts.json, opts.force)

    algo = resolve_algo(opts.algo)
    ctor = make_hasher(algo)
    flt = new_filter(opts.hidden or opts.all, opts.junk or opts.all, opts.dev or opts.all, opts.follow)
    flt["include"] = compile_globs(split_list(opts.include))
    flt["ignore"] = compile_globs(split_list(opts.ignore))
    flt["exts"] = {x.lower().lstrip(".") for x in split_list(opts.ext)} or None
    flt["depth"] = opts.depth if opts.depth > 0 else (0 if opts.recursive else 1)
    flt["min_size"] = max(parse_size(opts.min_size) if opts.min_size else 0, 1)
    flt["max_size"] = parse_size(opts.max_size) if opts.max_size else 0

    show = c.is_terminal
    targets = opts.targets or ["."]
    start_time = time.monotonic()

    if show:
        where = ", ".join(targets) if len(targets) <= 3 else f"{len(targets)} targets"
        mode = "  ·  recursive" if flt["depth"] != 1 else ""
        print_header("shax dupes", f"{algo}  ·  {escape(where)}{mode}")

    entries, problems = collect(targets, flt, show)
    scanned = len(entries)

    inodes = set()
    unique = []
    for entry in entries:
        key = (entry["dev"], entry["ino"])
        if entry["ino"] and key in inodes:
            continue
        inodes.add(key)
        unique.append(entry)

    by_size = defaultdict(list)
    for entry in unique:
        by_size[entry["size"]].append(entry)
    candidates = [group for group in by_size.values() if len(group) > 1]

    large = [e for group in candidates if group[0]["size"] > HEAD_SIZE for e in group]
    if large:
        run_hashing(large, ctor, opts.jobs, show, label="Sampling", head=HEAD_SIZE)
        problems += [(e["path"], e["error"]) for e in large if e["error"]]
        by_head = defaultdict(list)
        for entry in large:
            if entry["digest"]:
                by_head[(entry["size"], entry["digest"])].append(entry)
                entry["digest"] = None
        candidates = [g for g in candidates if g[0]["size"] <= HEAD_SIZE] + [g for g in by_head.values() if len(g) > 1]

    rest = sorted([e for group in candidates for e in group if not e["error"]], key=lambda e: e["path"])
    db = open_cache(not opts.no_cache and not os.environ.get("SHAX_NO_CACHE"))
    if db:
        cache_lookup(db, rest, algo)
    try:
        run_hashing(rest, ctor, opts.jobs, show, label="Comparing")
    finally:
        if db:
            cache_store(db, rest, algo)
            db.close()
    problems += [(e["path"], e["error"]) for e in rest if e["error"]]

    by_digest = defaultdict(list)
    for entry in rest:
        if entry["digest"]:
            by_digest[(entry["size"], entry["digest"])].append(entry)
    groups = sorted(
        [g for g in by_digest.values() if len(g) > 1],
        key=lambda g: (-g[0]["size"] * (len(g) - 1), g[0]["path"])
    )
    redundant = sum(len(g) - 1 for g in groups)
    reclaimable = sum(g[0]["size"] * (len(g) - 1) for g in groups)

    if opts.json:
        doc = {
            "tool": "shax",
            "version": VERSION,
            "algorithm": algo,
            "scanned": scanned,
            "groups": [
                {
                    "hash": g[0]["digest"], "size": g[0]["size"], "count": len(g),
                    "reclaimable": g[0]["size"] * (len(g) - 1),
                    "files": [shown(e["path"]) for e in g],
                }
                for g in groups
            ],
            "redundant_files": redundant,
            "reclaimable_bytes": reclaimable,
        }
        text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
        if opts.json == "-":
            write_stdout(text)
        else:
            save_output(opts.json, text)
    elif not opts.quiet:
        if OUT_TTY:
            for g in groups:
                c.print(f"[yellow]→[/yellow] [bold]{len(g)} copies[/bold]  ·  {human_size(g[0]['size'])} each  ·  [dim]{g[0]['digest'][:16]}...[/dim]")
                for entry in g:
                    c.print(f"    {escape(shown(entry['path']))}", soft_wrap=True)
        else:
            write_stdout("\n".join("".join(f"{e['digest']}  {e['path']}\n" for e in g) for g in groups))
    print_problems(problems)

    if show:
        rows = [
            ("Groups", f"[yellow]{len(groups):,}[/yellow]"),
            ("Redundant", f"[yellow]{redundant:,}[/yellow]"),
            ("Reclaimable", f"[green]{human_size(reclaimable)}[/green]"),
            ("Scanned", f"{scanned:,}"),
            ("Failed", f"[red]{len(problems):,}[/red]"),
            ("Time", f"[cyan]{human_time(time.monotonic() - start_time)}[/cyan]"),
        ]
        if opts.json and opts.json != "-":
            rows.append(("JSON", f"[dim]{escape(opts.json)}[/dim]"))
        print_summary("shax dupes", rows)

    sys.exit(EXIT_ERROR if problems else EXIT_SUCCESS)


def run_cache(args):
    parser = argparse.ArgumentParser(prog="shax cache", add_help=False)
    parser.add_argument("--clear", action="store_true")
    parser.add_argument("--prune", action="store_true")
    opts, unknown = parser.parse_known_args(args)

    if unknown:
        fail(f"Unknown option: {escape(unknown[0])}")

    path = cache_path()

    if opts.clear:
        removed = False
        try:
            for suffix in ["", "-wal", "-shm"]:
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)
                    removed = True
        except OSError as e:
            fail(f"Cannot clear cache: {escape(e.strerror or str(e))}")
        c.print("[green]✓[/green] Cache cleared." if removed else "[yellow]→[/yellow] Cache is already empty.")
        sys.exit(EXIT_SUCCESS)

    if not os.path.exists(path):
        c.print(f"[yellow]→[/yellow] No cache yet. It will be created at [dim]{escape(path)}[/dim]")
        sys.exit(EXIT_SUCCESS)

    db = open_cache()
    if db is None:
        fail(f"Cannot open cache: {escape(path)}")
    try:
        if opts.prune:
            gone = [(p,) for (p,) in db.execute("SELECT DISTINCT path FROM hashes") if not os.path.exists(p)]
            with db:
                db.executemany("DELETE FROM hashes WHERE path = ?", gone)
            db.execute("VACUUM")
            c.print(f"[green]✓[/green] Removed entries for {len(gone):,} file{'s' if len(gone) != 1 else ''} that no longer exist.")
        counts = db.execute("SELECT algo, COUNT(*) FROM hashes GROUP BY algo ORDER BY 2 DESC").fetchall()
    except sqlite3.Error as e:
        fail(f"Cannot read cache: {escape(str(e))}")
    db.close()

    print_summary("shax cache", [
        ("Location", f"[dim]{escape(path)}[/dim]"),
        ("Size", human_size(os.path.getsize(path))),
        ("Entries", ", ".join(f"{n:,} {algo}" for algo, n in counts) or "0"),
    ])
    sys.exit(EXIT_SUCCESS)


def usage():
    out = Console(highlight=False)
    out.print(f"[white]shax {VERSION}[/white] - Fast SHA checksums for files and folders")
    out.print()
    out.print("[yellow]Usage:[/yellow] shax \\[options] \\[files or directories...]")
    out.print("       shax verify \\[options] \\[checksum files or directories...]")
    out.print("       shax dupes  \\[options] \\[files or directories...]")
    out.print("       shax cache  [--clear] [--prune]")
    out.print()
    out.print("[yellow]Commands:[/yellow]")
    out.print("  [cyan](default)[/cyan]                Hash the given files and directories")
    out.print("  [cyan]verify[/cyan]                   Check files against manifests and sidecar files")
    out.print("  [cyan]dupes[/cyan]                    Find files with identical content")
    out.print("  [cyan]cache[/cyan]                    Show, prune, or clear the incremental cache")
    out.print()
    out.print("[yellow]Options:[/yellow]")
    out.print("  [cyan]-a, --algo NAME[/cyan]          Hash algorithm (default: sha256)")
    out.print("  [cyan]-r, --recursive[/cyan]          Recursive search")
    out.print("  [cyan]-d, --depth N[/cyan]            Recursive search limited to N levels")
    out.print("  [cyan]-m, --manifest[/cyan]           Write one manifest file (e.g. SHA256SUMS)")
    out.print("  [cyan]-o, --output FILE[/cyan]        Write the manifest to FILE")
    out.print("  [cyan]-s, --sidecar[/cyan]            Write a checksum file next to each file")
    out.print("  [cyan]-c, --check HASH[/cyan]         Compare a single file against HASH")
    out.print("  [cyan]-f, --force[/cyan]              Overwrite existing output files")
    out.print("  [cyan]-t, --timestamp[/cyan]          Add timestamp to output filenames")
    out.print("  [cyan]-p, --print[/cyan]              Print per-file lines even when writing files")
    out.print("  [cyan]-q, --quiet[/cyan]              Suppress per-file output, show only summary")
    out.print("  [cyan]-j, --jobs N[/cyan]             Parallel workers (default: CPU count)")
    out.print("  [cyan]-H, --hidden[/cyan]             Include hidden files and directories")
    out.print("  [cyan]-L, --follow[/cyan]             Follow symbolic links")
    out.print("  [cyan]-A, --all[/cyan]                Include hidden, junk, and dev files")
    out.print("  [cyan]    --junk[/cyan]               Include junk files (.DS_Store, ._*, Thumbs.db)")
    out.print("  [cyan]    --dev[/cyan]                Include dev directories (.git, node_modules, venv)")
    out.print("  [cyan]    --ext LIST[/cyan]           Only files with these extensions (comma-separated)")
    out.print("  [cyan]    --include LIST[/cyan]       Only files matching glob patterns (comma-separated)")
    out.print("  [cyan]    --ignore LIST[/cyan]        Additional ignore patterns (comma-separated)")
    out.print("  [cyan]    --min-size SIZE[/cyan]      Skip smaller files (e.g. 500k, 10M, 2G)")
    out.print("  [cyan]    --max-size SIZE[/cyan]      Skip larger files")
    out.print("  [cyan]    --json FILE[/cyan]          Export results as JSON (- for stdout)")
    out.print("  [cyan]    --csv FILE[/cyan]           Export results as CSV (- for stdout)")
    out.print("  [cyan]    --tag[/cyan]                BSD-style lines: SHA256 (file) = hash")
    out.print("  [cyan]    --dry-run[/cyan]            Preview without hashing")
    out.print("  [cyan]    --no-cache[/cyan]           Read every file again, ignore the cache")
    out.print("  [cyan]    --version[/cyan]            Print version and exit")
    out.print("  [cyan]-h, --help[/cyan]               Show this help")
    out.print()
    out.print("[yellow]Options for verify:[/yellow]")
    out.print("  [cyan]-r, --recursive[/cyan]          Also search subdirectories for checksum files")
    out.print("  [cyan]-v, --verbose[/cyan]            List files that are OK too")
    out.print("  [cyan]    --no-new[/cyan]             Do not report files missing from the manifest")
    out.print("  [cyan]    --strict[/cyan]             Treat new files as a failure")
    out.print()
    out.print("[yellow]Options for cache:[/yellow]")
    out.print("  [cyan]    --clear[/cyan]              Delete the cache")
    out.print("  [cyan]    --prune[/cyan]              Remove entries for files that no longer exist")
    out.print()
    out.print("[yellow]Algorithms:[/yellow]")
    out.print("  sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256")
    out.print("  sha3-224 sha3-256 sha3-384 sha3-512")
    out.print()
    out.print("[yellow]Env:[/yellow]")
    out.print("  [cyan]SHAX_ALGO[/cyan]                Replace the default algorithm")
    out.print("  [cyan]SHAX_CACHE[/cyan]               Replace the cache file location")
    out.print("  [cyan]SHAX_NO_CACHE[/cyan]            Disable the cache when set")


def main():
    args = sys.argv[1:]

    if args and args[0] == "help" or "-h" in args or "--help" in args:
        usage()
        sys.exit(EXIT_SUCCESS)

    if args and args[0] in ("--version", "-V", "version"):
        print(f"shax {VERSION}")
        sys.exit(EXIT_SUCCESS)

    if args and args[0] == "verify":
        run_verify(args[1:])
    elif args and args[0] == "dupes":
        run_dupes(args[1:])
    elif args and args[0] == "cache":
        run_cache(args[1:])
    else:
        run_hash(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        c.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(130)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(141)
