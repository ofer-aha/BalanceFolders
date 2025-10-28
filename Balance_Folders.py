#!/usr/bin/env python3
"""
Balance sequentially numbered folders (1,2,3,...) so each has exactly TARGET files.

Enhancements:
* Multi-level borrowing between folders
* Auto-create missing folders for surplus
* Auto-delete empty folders (during & after balancing)
* Dry run and verbose modes
* Progress bar option
* Detailed summary report
* Verbose log file written by default (balance_folders.log)
* Optional --log argument for custom log file
* Execution time measurement

Usage examples:
    python balance_folders.py
    python balance_folders.py --base "D:/data/sets" --target 200
    python balance_folders.py --dry-run -v
"""

import argparse
import os
import shutil
import sys
import time
from typing import List, Dict
from math import floor
from datetime import datetime


# ---------------------------- Logging ---------------------------- #

def init_log_file(base_dir: str, custom_path: str | None = None) -> str:
    """Create or rotate log file."""
    log_path = custom_path or os.path.join(base_dir, "balance_folders.log")
    if os.path.exists(log_path) and not custom_path:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        rotated = os.path.join(base_dir, f"balance_folders_{timestamp}.log")
        try:
            shutil.move(log_path, rotated)
        except Exception:
            pass
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "w", encoding="utf-8") as f:
        f.write(f"Balance Folders Log - {datetime.now()}\n")
        f.write("=" * 60 + "\n")
    return log_path


def log_message(message: str, verbose: bool, log_path: str):
    """Write a message to both log file and (if verbose) stdout."""
    line = message.strip()
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    if verbose:
        print(line)


# ---------------------------- Helper Functions ---------------------------- #

def list_numeric_folders(base_dir: str) -> Dict[int, str]:
    mapping = {}
    for name in os.listdir(base_dir):
        full = os.path.join(base_dir, name)
        if os.path.isdir(full) and name.isdigit():
            mapping[int(name)] = full
    return mapping


def list_files(folder: str) -> List[str]:
    files = []
    try:
        for entry in os.scandir(folder):
            if entry.is_file():
                files.append(entry.path)
    except FileNotFoundError:
        return []
    files.sort()
    return files


def ensure_folder(path: str, dry_run: bool, verbose: bool, summary: dict, log_path: str):
    if not os.path.exists(path):
        log_message(f"[+] Creating folder: {path}", verbose, log_path)
        if not dry_run:
            os.makedirs(path, exist_ok=True)
        summary["folders_created"] += 1


def delete_if_empty(folder: str, dry_run: bool, verbose: bool, summary: dict, log_path: str):
    try:
        if not os.path.isdir(folder):
            return
        if not os.listdir(folder):
            log_message(f"[x] Removing empty folder: {folder}", verbose, log_path)
            if not dry_run:
                os.rmdir(folder)
            summary["folders_deleted"] += 1
    except Exception as e:
        log_message(f"[!] Failed to remove {folder}: {e}", True, log_path)


def cleanup_empty_folders(base_dir: str, dry_run: bool, verbose: bool, summary: dict, log_path: str):
    """Final cleanup pass for any empty numeric folders."""
    folders = list_numeric_folders(base_dir)
    deleted = 0
    for num, folder in sorted(folders.items()):
        try:
            if os.path.isdir(folder) and not os.listdir(folder):
                log_message(f"[x] Final cleanup: removing empty folder {folder}", verbose, log_path)
                if not dry_run:
                    os.rmdir(folder)
                deleted += 1
        except Exception as e:
            log_message(f"[!] Cleanup error on {folder}: {e}", True, log_path)
    summary["folders_deleted"] += deleted
    if deleted > 0:
        log_message(f"[i] Cleanup removed {deleted} empty folder(s).", verbose, log_path)


def move_files(files: List[str], dest_folder: str, dry_run: bool, verbose: bool, summary: dict, log_path: str):
    moved = 0
    for f in files:
        dest_path = os.path.join(dest_folder, os.path.basename(f))
        log_message(f"    Move: {f} -> {dest_path}", verbose, log_path)
        if not dry_run:
            base, ext = os.path.splitext(dest_path)
            counter = 1
            new_dest = dest_path
            while os.path.exists(new_dest):
                new_dest = f"{base}__{counter}{ext}"
                counter += 1
            try:
                shutil.move(f, new_dest)
            except Exception as e:
                log_message(f"[!] Failed to move {f}: {e}", True, log_path)
                continue
        moved += 1
    summary["files_moved"] += moved


def render_progress(prefix: str, index: int, total: int, folder: str, file_count: int, target: int):
    total = max(total, 1)
    pct = (index + 1) / total
    bar_len = 30
    filled = floor(pct * bar_len)
    bar = '█' * filled + '░' * (bar_len - filled)
    percent_txt = f"{pct*100:6.2f}%"
    folder_name = os.path.basename(folder.rstrip(os.sep)) or folder
    line = f"{prefix} [{bar}] {percent_txt} | folder {folder_name} | files={file_count} target={target}"
    try:
        cols = shutil.get_terminal_size((100, 20)).columns
    except Exception:
        cols = 100
    if len(line) < cols:
        line = line + ' ' * (cols - len(line) - 1)
    else:
        line = line[:cols-1]
    sys.stdout.write('\r' + line)
    sys.stdout.flush()


# ---------------------------- Core Logic ---------------------------- #

def balance_folders(base_dir: str, target: int, dry_run: bool, verbose: bool, show_progress: bool, log_path: str):
    folders = list_numeric_folders(base_dir)
    if not folders:
        print("[!] No numeric folders found.")
        return

    log_message(f"[i] Logging to: {log_path}", True, log_path)

    summary = {
        "folders_processed": 0,
        "folders_created": 0,
        "folders_deleted": 0,
        "files_moved": 0,
        "unresolved_deficits": 0,
        "total_files": 0,
    }

    current_index = 0
    ordered_numbers = sorted(folders.keys())

    while current_index < len(ordered_numbers):
        total_snapshot = len(ordered_numbers)
        num = ordered_numbers[current_index]
        folder_path = folders[num]
        files = list_files(folder_path)
        count = len(files)
        summary["total_files"] += count

        if show_progress:
            render_progress("Progress", current_index, total_snapshot, folder_path, count, target)
        log_message(f"[Folder {num}] {folder_path} has {count} files", verbose, log_path)

        # --- Surplus case ---
        if count > target:
            surplus_count = count - target
            surplus_files = files[target:]
            next_num = num + 1
            next_folder = folders.get(next_num, os.path.join(base_dir, str(next_num)))

            ensure_folder(next_folder, dry_run, verbose, summary, log_path)
            if next_num not in folders:
                folders[next_num] = next_folder
                ordered_numbers = sorted(folders.keys())

            log_message(f"  > Surplus {surplus_count} file(s); moving to folder {next_num}", verbose, log_path)
            move_files(surplus_files, next_folder, dry_run, verbose, summary, log_path)
            delete_if_empty(folder_path, dry_run, verbose, summary, log_path)

        # --- Deficit case (multi-folder borrow) ---
        elif count < target:
            deficit = target - count
            log_message(f"  > Deficit of {deficit} file(s); attempting multi-folder borrow", verbose, log_path)

            donor_index = current_index + 1
            while deficit > 0 and donor_index < len(ordered_numbers):
                donor_num = ordered_numbers[donor_index]
                donor_folder = folders[donor_num]
                donor_files = list_files(donor_folder)

                if donor_files:
                    take_now = min(deficit, len(donor_files))
                    to_move = donor_files[:take_now]
                    log_message(f"    > Borrowing {take_now} file(s) from folder {donor_num}", verbose, log_path)
                    move_files(to_move, folder_path, dry_run, verbose, summary, log_path)
                    delete_if_empty(donor_folder, dry_run, verbose, summary, log_path)
                    deficit -= take_now
                else:
                    log_message(f"    > Folder {donor_num} empty; skipping", verbose, log_path)
                donor_index += 1

            if deficit > 0:
                log_message(f"  > Could not fully satisfy deficit; still missing {deficit} file(s)", verbose, log_path)
                summary["unresolved_deficits"] += deficit

        else:
            log_message("  > Already balanced.", verbose, log_path)

        summary["folders_processed"] += 1
        if show_progress and not verbose:
            sys.stdout.write('\n')
        current_index += 1

    # ---------------- Final Cleanup ----------------
    cleanup_empty_folders(base_dir, dry_run, verbose, summary, log_path)

    # ---------------- Summary Output ----------------
    report = [
        "\n[✓] Balancing pass complete.",
        "\n===== SUMMARY REPORT =====",
        f"  Folders processed : {summary['folders_processed']}",
        f"  Folders created   : {summary['folders_created']}",
        f"  Folders deleted   : {summary['folders_deleted']}",
        f"  Files moved       : {summary['files_moved']}",
        f"  Total files seen  : {summary['total_files']}",
        f"  Unresolved deficit: {summary['unresolved_deficits']}",
        f"  Mode              : {'DRY-RUN' if dry_run else 'EXECUTION'}",
        "==========================",
    ]

    for line in report:
        log_message(line, True, log_path)

    if dry_run:
        log_message("[i] (Dry run) No actual file moves or deletions were performed.", True, log_path)


# ---------------------------- CLI Interface ---------------------------- #

def main():
    ap = argparse.ArgumentParser(description="Balance numbered folders so each has a target file count.")
    ap.add_argument("--base", default=".", help="Base directory containing numeric folders (default: current dir).")
    ap.add_argument("--target", type=int, default=200, help="Target number of files per folder (default: 200).")
    ap.add_argument("--dry-run", action="store_true", help="Show actions without moving files.")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose output.")
    ap.add_argument("--progress", action="store_true", help="Show live single-line progress bar.")
    ap.add_argument("--log", help="Optional path for custom log file.")
    args = ap.parse_args()

    if args.target <= 0:
        ap.error("Target must be > 0")

    start_time = time.time()
    log_path = init_log_file(args.base, args.log)

    print(f"[i] Base: {os.path.abspath(args.base)} | Target: {args.target} | Dry-run: {args.dry_run}")
    balance_folders(args.base, args.target, args.dry_run, args.verbose, args.progress, log_path)

    elapsed = time.time() - start_time
    print(f"\n[i] Elapsed time: {elapsed:.2f} seconds")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"\n[i] Elapsed time: {elapsed:.2f} seconds\n")


if __name__ == "__main__":
    main()
