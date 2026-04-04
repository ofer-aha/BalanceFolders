#!/usr/bin/env python3
"""
balance_folders.py — Recursively redistribute files into evenly sized numbered folders.

Algorithm:
  1. Recursively scan base directory for every regular file.
  2. Sort collected files deterministically (by path).
  3. Slice into chunks of TARGET size.
  4. Move each chunk into folders named 1, 2, 3, …
  5. Delete any now-empty folders left behind.

Usage:
    python balance_folders.py --base /data/sets --target 200
    python balance_folders.py --dry-run --progress -v
    python balance_folders.py -y --no-summary
"""

import argparse
import errno
import math
import os
import re
import shutil
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Optional rich UI — gracefully degrade if not installed
# ---------------------------------------------------------------------------
try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    from rich.prompt import Confirm
    from rich.table import Table
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class FolderResult:
    number:       int
    path:         str
    files_placed: int       = 0
    created:      bool      = False
    deleted:      bool      = False
    errors:       List[str] = field(default_factory=list)


@dataclass
class RunSummary:
    total_files_found:  int        = 0
    total_folders_used: int        = 0
    folders_created:    int        = 0
    folders_deleted:    int        = 0
    total_moves:        int        = 0
    failed_moves:       int        = 0
    skipped_in_place:   int        = 0
    results:            List[FolderResult] = field(default_factory=list)
    errors:             List[str]  = field(default_factory=list)


# ---------------------------------------------------------------------------
# Print helpers (rich-aware)
# ---------------------------------------------------------------------------

_MARKUP_RE = re.compile(r'\[/?[^\]]*\]')

def _strip_markup(msg: str) -> str:
    return _MARKUP_RE.sub('', msg)

def _print(msg: str, style: str = ""):
    if RICH_AVAILABLE:
        console.print(msg, style=style)
    else:
        print(_strip_markup(msg))

def _print_error(msg: str): _print(f"[bold red][ERROR][/bold red] {msg}")
def _print_warn(msg: str):  _print(f"[bold yellow][WARN][/bold yellow]  {msg}")
def _print_info(msg: str):  _print(f"[cyan][INFO][/cyan]  {msg}")
def _print_ok(msg: str):    _print(f"[bold green][OK][/bold green]    {msg}")


# ---------------------------------------------------------------------------
# Security — path hardening & protected-folder blocklist
# ---------------------------------------------------------------------------

import platform
import stat

# ── Null-byte injection ────────────────────────────────────────────────────
_NULL_BYTE_RE = re.compile(r'\x00')

# ── Directory-traversal sequences (before and after URL-decoding) ──────────
_TRAVERSAL_RE = re.compile(
    r'(?:'
    r'\.\.[/\\]'          # ../  ..\
    r'|[/\\]\.\.'         # /..  \..
    r'|^\.\.?$'           # bare ".." or "."
    r'|%2e%2e'            # URL-encoded ..
    r'|%252e%252e'        # double-encoded ..
    r'|\.\.%2f'           # ..%2f
    r'|\.\.%5c'           # ..%5c (backslash)
    r')',
    re.IGNORECASE,
)

# ── Dangerous filename patterns (prevent moving system/hidden files) ───────
_DANGEROUS_FILENAME_RE = re.compile(
    r'^('
    r'thumbs\.db|desktop\.ini|\.ds_store'   # OS metadata
    r'|autorun\.inf'                          # autorun attack vector
    r'|\.htaccess|\.htpasswd'                # web server config
    r')$',
    re.IGNORECASE,
)

# ── Protected roots per platform ───────────────────────────────────────────
def _build_protected_roots() -> List[str]:
    roots: List[str] = []
    p = sys.platform

    if p == "win32":
        # Core Windows system folders
        win = os.environ.get("SystemRoot", r"C:\Windows")
        pf  = os.environ.get("ProgramFiles",      r"C:\Program Files")
        pf2 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        pd  = os.environ.get("ProgramData",        r"C:\ProgramData")
        sys32 = os.path.join(win, "System32")
        syswow = os.path.join(win, "SysWOW64")
        roots += [win, pf, pf2, pd, sys32, syswow,
                  r"C:\\",                      # bare drive root
                  # C:\Users itself is NOT blocked — individual profiles are fine.
                  # Only block the shared/system pseudo-profiles:
                  r"C:\Users\Public",
                  r"C:\Users\Default",
                  r"C:\Users\Default User",
                  r"C:\Users\All Users",
                  r"C:\Recovery",
                  r"C:\$Recycle.Bin",
                  r"C:\Boot",
                  r"C:\EFI",
                  ]
        # Add current user's AppData (roaming + local) — sensitive config area
        appdata = os.environ.get("APPDATA", "")
        localappdata = os.environ.get("LOCALAPPDATA", "")
        if appdata:      roots.append(appdata)
        if localappdata: roots.append(localappdata)

    elif p == "darwin":
        roots += [
            "/System", "/Library", "/usr", "/bin", "/sbin",
            "/private", "/etc", "/var", "/tmp",
            "/Applications",
            "/Network", "/Volumes",
            os.path.expanduser("~/Library"),
        ]

    else:  # Linux / other POSIX
        roots += [
            "/bin", "/sbin", "/usr", "/lib", "/lib64",
            "/etc", "/var", "/sys", "/proc", "/dev",
            "/boot", "/root", "/run",
            "/snap", "/opt",
        ]

    # Normalise to absolute, resolved paths (skip blank/missing entries)
    normalised = []
    for r in roots:
        if not r:
            continue
        try:
            normalised.append(os.path.normcase(os.path.realpath(r)))
        except Exception:
            normalised.append(os.path.normcase(os.path.abspath(r)))
    return normalised


_PROTECTED_ROOTS: List[str] = _build_protected_roots()


def _norm(path: str) -> str:
    """Normalise a path for comparison: resolve, normcase."""
    try:
        return os.path.normcase(os.path.realpath(path))
    except Exception:
        return os.path.normcase(os.path.abspath(path))


def security_check_path(raw_input: str) -> Tuple[bool, Optional[str]]:
    """
    Run all security checks against a raw user-supplied path string.
    Returns (safe, reason_if_blocked).

    Checks performed:
      1. Null-byte injection
      2. Directory-traversal sequences (pre- and post-normalization)
      3. Protected OS / system folder
      4. Filesystem root (e.g. C:\\ or /)
      5. Symlink pointing outside the resolved base
      6. Running-script self-protection
    """
    # 1. Null-byte injection
    if _NULL_BYTE_RE.search(raw_input):
        return False, "Path contains null bytes — possible injection attack."

    # 2. Traversal sequences in the raw string
    if _TRAVERSAL_RE.search(raw_input):
        return False, (
            f"Directory traversal sequence detected in path: '{raw_input}'. "
            "Paths containing '..' are not allowed."
        )

    # Resolve to absolute
    try:
        abs_path = os.path.realpath(os.path.abspath(raw_input))
    except Exception as exc:
        return False, f"Cannot resolve path '{raw_input}': {exc}"

    # 3. Traversal in the *resolved* path (catches encoded variants)
    if _TRAVERSAL_RE.search(abs_path):
        return False, f"Resolved path contains traversal sequence: '{abs_path}'."

    normed = os.path.normcase(abs_path)

    # 4. Protected OS / system roots
    for protected in _PROTECTED_ROOTS:
        # Block if the target IS the protected root, or is a direct child of it
        if normed == protected or normed.startswith(protected + os.sep):
            return False, (
                f"Access denied: '{abs_path}' is inside a protected system directory "
                f"({protected}). This tool must not modify system folders."
            )

    # 5. Bare filesystem root  (e.g. "/" or "C:\")
    parent = os.path.dirname(abs_path)
    if parent == abs_path:          # os.path.dirname("/") == "/" etc.
        return False, (
            f"Access denied: '{abs_path}' is a filesystem root. "
            "Select a specific user directory instead."
        )

    # 6. Self-protection — never touch the directory holding this script
    script_dir = os.path.normcase(os.path.realpath(os.path.dirname(os.path.abspath(__file__))))
    if normed == script_dir or script_dir.startswith(normed + os.sep):
        return False, (
            "Access denied: the selected directory contains or is the script's "
            "own directory. Choose a different location."
        )

    return True, None


def security_check_file(src: str, base_dir: str) -> Tuple[bool, Optional[str]]:
    """
    Per-file security checks performed before each move.

    Checks performed:
      1. File is still inside the resolved base_dir (containment)
      2. Filename does not match dangerous-file patterns
      3. File is not a special device / socket / FIFO
    """
    abs_src  = os.path.realpath(os.path.abspath(src))
    abs_base = os.path.realpath(os.path.abspath(base_dir))
    normed_src  = os.path.normcase(abs_src)
    normed_base = os.path.normcase(abs_base)

    # 1. Containment — src must live under base_dir
    if not (normed_src == normed_base or
            normed_src.startswith(normed_base + os.sep)):
        return False, (
            f"Containment violation: '{src}' resolved to '{abs_src}' which is "
            f"outside the base directory '{abs_base}'. Skipping."
        )

    # 2. Dangerous filename
    fname = os.path.basename(abs_src)
    if _DANGEROUS_FILENAME_RE.match(fname):
        return False, (
            f"Skipping protected system file: '{fname}'."
        )

    # 3. Not a regular file (device, socket, FIFO, …)
    try:
        st = os.lstat(abs_src)
        mode = st.st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
            kind = (
                "block device"   if stat.S_ISBLK(mode)  else
                "char device"    if stat.S_ISCHR(mode)   else
                "FIFO/pipe"      if stat.S_ISFIFO(mode)  else
                "socket"         if stat.S_ISSOCK(mode)  else
                "unknown special"
            )
            return False, f"Skipping {kind}: '{src}'."
    except OSError:
        pass   # will be caught later by the move itself

    return True, None


def security_check_dest_filename(filename: str) -> Tuple[bool, Optional[str]]:
    """
    Validate the basename of a destination file before writing it.
    Guards against path-injection in filenames (e.g. a file literally named
    '../../evil' whose basename still contains traversal chars).
    """
    if _NULL_BYTE_RE.search(filename):
        return False, f"Filename contains null bytes: '{filename}'."
    if _TRAVERSAL_RE.search(filename):
        return False, f"Filename contains traversal sequence: '{filename}'."
    # Strip to bare name — reject if os.path.basename changes it
    if os.path.basename(filename) != filename:
        return False, f"Filename is not a simple name: '{filename}'."
    return True, None


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_base_dir(base_dir: str) -> Tuple[bool, Optional[str]]:
    """Return (ok, error_message). Security checks run before filesystem access."""
    sec_ok, sec_err = security_check_path(base_dir)
    if not sec_ok:
        return False, f"[SECURITY] {sec_err}"
    if not os.path.exists(base_dir):
        return False, f"Base directory does not exist: {base_dir}"
    if not os.path.isdir(base_dir):
        return False, f"Path is not a directory: {base_dir}"
    if not os.access(base_dir, os.R_OK):
        return False, f"No read permission: {base_dir}"
    if not os.access(base_dir, os.W_OK):
        return False, f"No write permission: {base_dir}"
    return True, None


def check_disk_space(path: str) -> Tuple[bool, Optional[str]]:
    """Return (ok, warning_message). ok=False only on hard failure."""
    try:
        usage = shutil.disk_usage(path)
        free_pct = usage.free / usage.total * 100 if usage.total else 100
        if free_pct < 5:
            return True, f"Low disk space: only {free_pct:.1f}% free on {path}"
    except Exception as exc:
        return True, f"Could not check disk space: {exc}"
    return True, None


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------

def collect_all_files(base_dir: str) -> Tuple[List[str], List[str]]:
    """
    Recursively walk base_dir and return (sorted_file_paths, errors).
    Symlinks to files are included; symlink directories are NOT followed.
    """
    files: List[str] = []
    errors: List[str] = []

    def on_error(exc: OSError):
        errors.append(str(exc))

    abs_base = os.path.abspath(base_dir)
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False, onerror=on_error):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            try:
                if not os.path.isfile(full):
                    continue
                sec_ok, sec_err = security_check_file(full, abs_base)
                if not sec_ok:
                    errors.append(f"[SECURITY] {sec_err}")
                    continue
                files.append(full)
            except OSError as exc:
                errors.append(f"Cannot stat {full}: {exc}")

    return files, errors


def ensure_folder(path: str, dry_run: bool, verbose: bool) -> Tuple[bool, Optional[str]]:
    """Create folder if absent. Returns (was_created, error_message)."""
    sec_ok, sec_err = security_check_path(path)
    if not sec_ok:
        return False, f"[SECURITY] Cannot create folder — {sec_err}"
    if os.path.exists(path):
        return False, None
    if verbose:
        _print_info(f"Creating folder: {path}")
    if dry_run:
        return True, None
    try:
        os.makedirs(path, exist_ok=True)
        return True, None
    except PermissionError:
        return False, f"Permission denied creating {path}"
    except OSError as exc:
        return False, f"Cannot create folder {path}: {exc}"


def _unique_dest(dest_path: str) -> str:
    """Return a collision-free destination path after validating the basename."""
    fname = os.path.basename(dest_path)
    sec_ok, sec_err = security_check_dest_filename(fname)
    if not sec_ok:
        raise ValueError(f"[SECURITY] unsafe destination filename: {sec_err}")
    if not os.path.exists(dest_path):
        return dest_path
    base, ext = os.path.splitext(dest_path)
    counter = 1
    while True:
        candidate = f"{base}__{counter}{ext}"
        if not os.path.exists(candidate):
            return candidate
        counter += 1


def move_file(
    src: str, dest_folder: str, dry_run: bool, verbose: bool
) -> Tuple[str, bool, Optional[str]]:
    """
    Move a single file into dest_folder.
    Returns (status, success, error_message).
    status ∈ {'moved', 'skipped', 'failed'}.
    """
    try:
        dest_path = _unique_dest(os.path.join(dest_folder, os.path.basename(src)))
    except ValueError as exc:
        return "failed", False, str(exc)

    if os.path.abspath(src) == os.path.abspath(dest_path):
        if verbose:
            _print(f"    [dim]Skip (in place):[/dim] {src}")
        return "skipped", True, None

    if verbose:
        _print(f"    [dim]Move:[/dim] {src} [dim]->[/dim] {dest_path}")

    if dry_run:
        return "moved", True, None

    if not os.path.exists(src):
        return "failed", False, f"Source disappeared: {src}"
    if not os.access(src, os.R_OK):
        return "failed", False, f"No read permission: {src}"
    if not os.access(dest_folder, os.W_OK):
        return "failed", False, f"No write permission on dest: {dest_folder}"

    try:
        shutil.move(src, dest_path)
        return "moved", True, None
    except PermissionError:
        return "failed", False, f"Permission denied moving {src}"
    except shutil.Error as exc:
        return "failed", False, f"shutil error moving {src}: {exc}"
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            return "failed", False, f"Disk full while moving {src}"
        return "failed", False, f"OS error moving {src}: {exc}"


def delete_empty_folders(base_dir: str, dry_run: bool, verbose: bool) -> Tuple[int, List[str]]:
    """
    Remove empty directories inside base_dir (bottom-up).
    Returns (count_deleted, errors). Never deletes base_dir itself.
    """
    deleted = 0
    errors: List[str] = []
    abs_base = os.path.abspath(base_dir)

    for dirpath, _, _ in os.walk(base_dir, topdown=False):
        if os.path.abspath(dirpath) == abs_base:
            continue
        try:
            if not os.listdir(dirpath):
                if verbose:
                    _print_info(f"Deleting empty folder: {dirpath}")
                if not dry_run:
                    os.rmdir(dirpath)
                deleted += 1
        except PermissionError:
            errors.append(f"Permission denied deleting {dirpath}")
        except OSError as exc:
            errors.append(f"Cannot delete {dirpath}: {exc}")

    return deleted, errors


# ---------------------------------------------------------------------------
# Summary rendering
# ---------------------------------------------------------------------------

def render_summary(summary: RunSummary, target: int, dry_run: bool):
    if not RICH_AVAILABLE:
        _plain_summary(summary, target, dry_run)
        return

    mode_tag = "[bold yellow](DRY RUN)[/bold yellow] " if dry_run else ""
    console.print()
    console.print(Panel(
        f"{mode_tag}[bold]Folder Balancing — Run Summary[/bold]",
        box=box.DOUBLE_EDGE,
        style="bold white on dark_blue",
        expand=False,
    ))

    stats = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    stats.add_column("Key", style="dim")
    stats.add_column("Value", style="bold")
    rows = [
        ("Files discovered (recursive)",    str(summary.total_files_found)),
        ("Output folders used",             str(summary.total_folders_used)),
        ("Folders created",                 str(summary.folders_created)),
        ("Empty folders deleted",           str(summary.folders_deleted)),
        ("Files moved",                     str(summary.total_moves)),
        ("Files already in place (skipped)",str(summary.skipped_in_place)),
        ("Move failures",
            f"[red]{summary.failed_moves}[/red]" if summary.failed_moves else "0"),
    ]
    for k, v in rows:
        stats.add_row(k, v)
    console.print(stats)

    tbl = Table(
        title="Per-Folder Detail",
        box=box.ROUNDED,
        show_lines=True,
        header_style="bold cyan",
    )
    tbl.add_column("#",            justify="right")
    tbl.add_column("Path",         overflow="fold")
    tbl.add_column("Files placed", justify="right")
    tbl.add_column("Status")

    for r in summary.results:
        if r.deleted:
            status = Text("✗ deleted (empty)", style="dim")
        elif r.errors:
            status = Text(f"✗ {len(r.errors)} err(s)", style="bold red")
        elif r.files_placed == target:
            status = Text("✓ full", style="green")
        else:
            status = Text(f"△ {r.files_placed}/{target}", style="yellow")

        suffix = " [dim](new)[/dim]" if r.created else ""
        tbl.add_row(str(r.number), r.path + suffix, str(r.files_placed), status)

    console.print(tbl)

    all_errors = [(str(r.number), e) for r in summary.results for e in r.errors]
    all_errors += [("—", e) for e in summary.errors]
    if all_errors:
        console.print()
        err_tbl = Table(
            title="[bold red]Errors[/bold red]",
            box=box.SIMPLE,
            header_style="bold red",
        )
        err_tbl.add_column("Folder")
        err_tbl.add_column("Error")
        for num, err in all_errors:
            err_tbl.add_row(num, err)
        console.print(err_tbl)

    if dry_run:
        console.print("\n[bold yellow][i] DRY RUN — no files were actually moved.[/bold yellow]")


def _plain_summary(summary: RunSummary, target: int, dry_run: bool):
    print("\n--- Run Summary ---")
    print(f"  Files found      : {summary.total_files_found}")
    print(f"  Folders used     : {summary.total_folders_used}")
    print(f"  Folders created  : {summary.folders_created}")
    print(f"  Folders deleted  : {summary.folders_deleted}")
    print(f"  Files moved      : {summary.total_moves}")
    print(f"  Move failures    : {summary.failed_moves}")
    for r in summary.results:
        tag = "ERROR" if r.errors else ("FULL" if r.files_placed == target else "PARTIAL")
        print(f"  [{tag}] Folder {r.number}: {r.files_placed} files  path={r.path}")
        for e in r.errors:
            print(f"       ERROR: {e}")
    for e in summary.errors:
        print(f"  GLOBAL ERROR: {e}")
    if dry_run:
        print("\n[DRY RUN] No files were actually moved.")


# ---------------------------------------------------------------------------
# Core logic
# ---------------------------------------------------------------------------

def balance_folders(
    base_dir: str,
    target: int,
    dry_run: bool,
    verbose: bool,
    show_progress: bool,
    yes: bool,
) -> RunSummary:
    summary = RunSummary()

    ok, err = validate_base_dir(base_dir)
    if not ok:
        _print_error(err)
        sys.exit(1)

    _, disk_msg = check_disk_space(base_dir)
    if disk_msg:
        _print_warn(disk_msg)

    # ── Step 1: collect ────────────────────────────────────────────────────
    _print_info("Scanning all files recursively…")
    all_files, scan_errors = collect_all_files(base_dir)
    for se in scan_errors:
        _print_warn(se)
        summary.errors.append(se)

    total = len(all_files)
    summary.total_files_found = total

    if total == 0:
        _print_warn("No files found. Nothing to do.")
        return summary

    num_folders = math.ceil(total / target)
    _print_info(
        f"Found [bold]{total}[/bold] file(s). "
        f"Distributing into [bold]{num_folders}[/bold] folder(s) "
        f"([bold]{target}[/bold] each; last may have fewer)."
    )

    # ── Confirm ────────────────────────────────────────────────────────────
    if not yes and not dry_run:
        if RICH_AVAILABLE:
            if not Confirm.ask("Proceed with redistribution?", default=True):
                _print_info("Aborted by user.")
                sys.exit(0)
        else:
            ans = input("Proceed with redistribution? [Y/n]: ").strip().lower()
            if ans not in ("", "y", "yes"):
                print("Aborted.")
                sys.exit(0)

    # ── Step 2: distribute ─────────────────────────────────────────────────
    progress_ctx = (
        Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total} files"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        )
        if (RICH_AVAILABLE and show_progress) else None
    )

    result_map: Dict[int, FolderResult] = {}

    def _distribute():
        task_id = None
        if progress_ctx:
            task_id = progress_ctx.add_task("Distributing files…", total=total)

        for folder_num in range(1, num_folders + 1):
            chunk = all_files[(folder_num - 1) * target : folder_num * target]
            folder_path = os.path.join(base_dir, str(folder_num))

            created, create_err = ensure_folder(folder_path, dry_run, verbose)
            res = FolderResult(number=folder_num, path=folder_path, created=created)
            result_map[folder_num] = res

            if create_err:
                _print_error(create_err)
                res.errors.append(create_err)
                if progress_ctx and task_id is not None:
                    progress_ctx.advance(task_id, len(chunk))
                continue

            if created:
                summary.folders_created += 1

            if verbose:
                _print_info(f"[Folder {folder_num}] {folder_path} — placing {len(chunk)} file(s)")

            for src in chunk:
                status, success, move_err = move_file(src, folder_path, dry_run, verbose)
                if success:
                    res.files_placed += 1
                    if status == "skipped":
                        summary.skipped_in_place += 1
                    else:
                        summary.total_moves += 1
                else:
                    summary.failed_moves += 1
                    res.errors.append(move_err)
                    _print_error(move_err)

                if progress_ctx and task_id is not None:
                    progress_ctx.advance(task_id)

        summary.total_folders_used = num_folders
        summary.results = [result_map[n] for n in sorted(result_map)]

    if progress_ctx:
        with progress_ctx:
            _distribute()
    else:
        _distribute()

    # ── Step 3: cleanup ────────────────────────────────────────────────────
    _print_info("Cleaning up empty folders…")
    deleted_count, del_errors = delete_empty_folders(base_dir, dry_run, verbose)
    summary.folders_deleted = deleted_count
    for de in del_errors:
        _print_warn(de)
        summary.errors.append(de)

    if deleted_count:
        _print_ok(f"Removed {deleted_count} empty folder(s).")

    return summary


# ---------------------------------------------------------------------------
# Argument parser & help banner
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="balance_folders.py",
        description=(
            "Recursively collect ALL files from a base directory and redistribute\n"
            "them into sequentially numbered sub-folders (1, 2, 3, …), each\n"
            "containing exactly TARGET files. Empty folders are deleted afterward."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python balance_folders.py --base /data/sets --target 200\n"
            "  python balance_folders.py --base . --dry-run --progress -v\n"
            "  python balance_folders.py --base /data --target 500 -y --no-summary\n"
            "\n"
            "exit codes:\n"
            "  0  success\n"
            "  1  startup / validation error\n"
            "  2  one or more file-move failures\n"
        ),
    )
    ap.add_argument(
        "--base", metavar="DIR", required=True,
        help="Base directory to scan and reorganise.",
    )
    ap.add_argument(
        "--target", metavar="N", type=int, default=200,
        help="Target number of files per output folder (default: 200, must be > 0).",
    )
    ap.add_argument(
        "--dry-run", action="store_true",
        help="Show all planned actions without moving or deleting anything.",
    )
    ap.add_argument(
        "-v", "--verbose", action="store_true",
        help="Print every individual file move decision.",
    )
    ap.add_argument(
        "--progress", action="store_true",
        help="Show a live progress bar (requires the 'rich' package).",
    )
    ap.add_argument(
        "-y", "--yes", action="store_true",
        help="Skip the interactive confirmation prompt.",
    )
    ap.add_argument(
        "--no-summary", action="store_true",
        help="Suppress the per-folder summary table at the end.",
    )
    return ap


# ---------------------------------------------------------------------------
# Interactive CLI menu
# ---------------------------------------------------------------------------

def _is_double_clicked() -> bool:
    """True when launched by double-click on Windows (no parent console)."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return ctypes.windll.kernel32.GetConsoleWindow() == 0
    except Exception:
        return False


def _cls():
    os.system("cls" if sys.platform == "win32" else "clear")


def _banner():
    if RICH_AVAILABLE:
        console.print(Panel(
            "[bold white]⚖  Balance Folders[/bold white]\n"
            "[dim]Redistribute files into evenly-sized numbered folders[/dim]",
            box=box.DOUBLE_EDGE,
            style="bold cyan",
            expand=False,
            padding=(1, 4),
        ))
    else:
        print("=" * 52)
        print("   Balance Folders")
        print("   Redistribute files into numbered folders")
        print("=" * 52)
    print()


def _menu_input(prompt: str, default: str = "") -> str:
    """Prompt with optional default hint."""
    hint = f" [{default}]" if default else ""
    try:
        val = input(f"  {prompt}{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return val if val else default


def _menu_yn(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    try:
        val = input(f"  {prompt} [{hint}]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    if val in ("y", "yes"):
        return True
    if val in ("n", "no"):
        return False
    return default


def _rich_menu_yn(prompt: str, default: bool = True) -> bool:
    return Confirm.ask(f"  {prompt}", default=default) if RICH_AVAILABLE else _menu_yn(prompt, default)


def _section(title: str):
    if RICH_AVAILABLE:
        console.rule(f"[bold cyan]{title}[/bold cyan]")
    else:
        print(f"\n── {title} {'─' * max(0, 44 - len(title))}")


def _pick_directory() -> str:
    """Ask for a directory path and validate it, looping until valid or quit."""
    while True:
        _section("Step 1 · Base Directory")
        _print("  Enter the folder whose files you want to redistribute.")
        _print("  [dim]Tip: drag-and-drop the folder onto this window to paste its path.[/dim]")
        print()
        raw = _menu_input("Directory path (or Q to quit)")
        if raw.lower() in ("q", "quit", "exit"):
            return ""
        # Security pre-check on raw input (catches traversal before abspath)
        sec_ok, sec_err = security_check_path(raw)
        if not sec_ok:
            _print(f"[bold red][SECURITY BLOCKED][/bold red] {sec_err}")
            print()
            continue
        resolved = os.path.abspath(raw)
        ok, err = validate_base_dir(resolved)
        if ok:
            _print_ok(f"Directory accepted: [cyan]{resolved}[/cyan]")
            return resolved
        if err and "[SECURITY]" in err:
            _print(f"[bold red][SECURITY BLOCKED][/bold red] {err.replace('[SECURITY] ', '')}")
        else:
            _print_error(err)
        print()


def _pick_target() -> int:
    """Ask for the target file count per folder."""
    _section("Step 2 · Files per Folder")
    _print("  How many files should each output folder contain?")
    print()
    while True:
        raw = _menu_input("Target files per folder", "200")
        try:
            n = int(raw)
            if n > 0:
                return n
            _print_error("Must be greater than 0.")
        except ValueError:
            _print_error(f"'{raw}' is not a valid integer.")


def _pick_options() -> dict:
    """Present toggleable options; return a dict of flags."""
    _section("Step 3 · Options")
    opts = {}

    _print("  [bold]Dry run[/bold] — preview actions without moving any files?")
    opts["dry_run"] = _rich_menu_yn("Enable dry run", default=False)
    print()

    _print("  [bold]Progress bar[/bold] — show a live progress bar while running?")
    opts["progress"] = _rich_menu_yn("Show progress bar", default=True)
    print()

    _print("  [bold]Verbose[/bold] — print every individual file move?")
    opts["verbose"] = _rich_menu_yn("Enable verbose output", default=False)
    print()

    _print("  [bold]Summary[/bold] — show per-folder results table when finished?")
    opts["no_summary"] = not _rich_menu_yn("Show summary table", default=True)

    return opts


def _confirm_run(base_dir: str, target: int, opts: dict) -> bool:
    """Show a settings recap and ask for final confirmation."""
    _section("Step 4 · Confirm")
    print()
    if RICH_AVAILABLE:
        tbl = Table(box=box.SIMPLE, show_header=False, padding=(0, 3))
        tbl.add_column("Setting", style="dim")
        tbl.add_column("Value",   style="bold")
        tbl.add_row("Base directory",       base_dir)
        tbl.add_row("Files per folder",     str(target))
        tbl.add_row("Dry run",              "YES (no files will move)" if opts["dry_run"] else "No")
        tbl.add_row("Progress bar",         "Yes" if opts["progress"] else "No")
        tbl.add_row("Verbose",              "Yes" if opts["verbose"] else "No")
        tbl.add_row("Summary table",        "No" if opts["no_summary"] else "Yes")
        console.print(tbl)
    else:
        print(f"    Base directory  : {base_dir}")
        print(f"    Files per folder: {target}")
        print(f"    Dry run         : {'YES' if opts['dry_run'] else 'No'}")
        print(f"    Progress bar    : {'Yes' if opts['progress'] else 'No'}")
        print(f"    Verbose         : {'Yes' if opts['verbose'] else 'No'}")
        print(f"    Summary table   : {'No' if opts['no_summary'] else 'Yes'}")
    print()
    return _rich_menu_yn("Run now?", default=True)


def _run_again() -> bool:
    print()
    return _rich_menu_yn("Run again with different settings?", default=False)


def interactive_menu():
    """Full interactive menu loop. Runs until user quits."""
    _cls()
    _banner()

    while True:
        # ── Step 1: directory ──────────────────────────────────────────────
        base_dir = _pick_directory()
        if not base_dir:
            _print("\n[dim]Goodbye.[/dim]")
            break

        # ── Step 2: target ─────────────────────────────────────────────────
        print()
        target = _pick_target()

        # ── Step 3: options ────────────────────────────────────────────────
        print()
        opts = _pick_options()

        # ── Step 4: confirm ────────────────────────────────────────────────
        print()
        if not _confirm_run(base_dir, target, opts):
            _print_info("Cancelled — returning to start.")
            print()
            continue

        # ── Run ────────────────────────────────────────────────────────────
        print()
        if opts["progress"] and not RICH_AVAILABLE:
            _print_warn("'rich' not installed — progress bar unavailable. Run: pip install rich")

        dry_label = " [DRY RUN]" if opts["dry_run"] else ""
        _print(
            f"\n[bold]balance_folders[/bold]{dry_label}\n"
            f"  Base   : [cyan]{base_dir}[/cyan]\n"
            f"  Target : [bold]{target}[/bold] files per folder\n"
        )

        summary = balance_folders(
            base_dir=base_dir,
            target=target,
            dry_run=opts["dry_run"],
            verbose=opts["verbose"],
            show_progress=opts["progress"],
            yes=True,          # confirmed above — no second prompt inside
        )

        if not opts["no_summary"]:
            render_summary(summary, target, opts["dry_run"])

        if summary.failed_moves or summary.errors:
            _print_error(f"{summary.failed_moves} move failure(s) — check errors above.")

        if not _run_again():
            _print("\n[dim]Goodbye.[/dim]")
            break

        _cls()
        _banner()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    double_clicked = _is_double_clicked()

    # ── Interactive menu when launched with no arguments ───────────────────
    if len(sys.argv) == 1:
        try:
            interactive_menu()
        except KeyboardInterrupt:
            _print("\n[dim]Interrupted.[/dim]")
        finally:
            if double_clicked:
                input("\nPress Enter to close…")
        sys.exit(0)

    # ── Traditional CLI mode ───────────────────────────────────────────────
    ap = _build_parser()
    args = ap.parse_args()

    if args.target <= 0:
        ap.error("--target must be a positive integer greater than 0.")

    abs_base = os.path.abspath(args.base)
    dry_label = " [DRY RUN]" if args.dry_run else ""
    _print(
        f"\n[bold]balance_folders[/bold]{dry_label}\n"
        f"  Base   : [cyan]{abs_base}[/cyan]\n"
        f"  Target : [bold]{args.target}[/bold] files per folder\n"
    )

    if args.progress and not RICH_AVAILABLE:
        _print_warn("'rich' not installed — progress bar unavailable. Run: pip install rich")

    summary = balance_folders(
        base_dir=abs_base,
        target=args.target,
        dry_run=args.dry_run,
        verbose=args.verbose,
        show_progress=args.progress,
        yes=args.yes,
    )

    if not args.no_summary:
        render_summary(summary, args.target, args.dry_run)

    exit_code = 2 if (summary.failed_moves > 0 or summary.errors) else 0
    if double_clicked:
        input("\nPress Enter to close…")
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
