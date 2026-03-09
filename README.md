# BalanceFolders

A Python utility that redistributes files across sequentially numbered folders (`1`, `2`, `3`, …) so that each folder contains exactly a **target** number of files.

---

## Features

- **Multi-level borrowing** – pulls files from multiple downstream folders to fill a deficit
- **Auto-create folders** – creates the next numbered folder automatically when a surplus exists
- **Auto-delete empty folders** – removes empty numeric folders during and after balancing
- **Dry-run mode** – previews every action without touching any file
- **Verbose mode** – prints detailed log messages to stdout
- **Live progress bar** – single-line progress display with percentage and file count
- **Automatic log rotation** – keeps a timestamped copy of the previous log on each run
- **Custom log path** – write the log to any location you choose
- **File-collision handling** – renames destination files with a numeric suffix (e.g. `file__1.txt`, `file__2.txt`) when a name conflict occurs
- **Execution-time report** – shows elapsed seconds after each run

---

## Requirements

- Python 3.10 or later (uses `X | Y` union type hints)
- No third-party packages – only the Python standard library

---

## Installation

No installation is required. Clone or download the repository and run the script directly:

```bash
git clone https://github.com/ofer-aha/BalanceFolders.git
cd BalanceFolders
```

---

## Usage

```
python Balance_Folders.py [OPTIONS]
```

### Options

| Option | Type | Default | Description |
|---|---|---|---|
| `--base PATH` | `str` | `.` | Base directory that contains the numeric sub-folders |
| `--target N` | `int` | `200` | Target number of files per folder |
| `--dry-run` | flag | off | Preview actions without moving or deleting files |
| `-v`, `--verbose` | flag | off | Print log messages to stdout |
| `--progress` | flag | off | Show a live single-line progress bar |
| `--log PATH` | `str` | `<base>/balance_folders.log` | Write the log to a custom path |

---

## Examples

```bash
# Balance the current directory with the default target of 200 files per folder
python Balance_Folders.py

# Balance a specific directory with a custom target
python Balance_Folders.py --base "D:/data/sets" --target 500

# Preview what would happen without moving any files
python Balance_Folders.py --dry-run --verbose

# Show a live progress bar while balancing
python Balance_Folders.py --progress

# Write the log to a custom location
python Balance_Folders.py --log "/var/log/balance_folders.log"
```

---

## How It Works

1. **Scan** – finds every numeric sub-folder (`1`, `2`, `3`, …) inside `--base`.
2. **Process in order** – iterates folders from lowest to highest number.
   - **Surplus** (`count > target`): moves the excess files to the next numbered folder, creating it if necessary.
   - **Deficit** (`count < target`): borrows files from subsequent folders one by one until the deficit is filled or no more donors remain.
   - **Balanced** (`count == target`): no action needed.
3. **Cleanup** – performs a final pass to delete any numeric folders that are now empty.
4. **Report** – prints and logs a summary:

```
===== SUMMARY REPORT =====
  Folders processed : 10
  Folders created   : 2
  Folders deleted   : 1
  Files moved       : 347
  Total files seen  : 2000
  Unresolved deficit: 0
  Mode              : EXECUTION
==========================
```

---

## Logging

By default, a log file named `balance_folders.log` is created inside the base directory. If that file already exists, it is automatically renamed to `balance_folders_<YYYYMMDD_HHMMSS>.log` before a new log is started.

Use `--log` to write to a different path:

```bash
python Balance_Folders.py --log "C:/logs/run.log"
```
