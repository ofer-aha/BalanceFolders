# ⚖ BalanceFolders

**Recursively redistribute files into evenly-sized, sequentially numbered folders.**

`Balance_Folders.py` collects every file under a base directory, sorts them deterministically, and slices them into numbered sub-folders (`1`, `2`, `3`, …) each containing exactly **TARGET** files. Empty folders left behind are automatically removed.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔁 Recursive scan | Collects all files from every sub-folder under the base directory |
| 📂 Auto-create folders | Creates numbered destination folders as needed |
| 🗑 Auto-delete empty folders | Removes empty folders during and after balancing |
| 🔍 Dry-run mode | Preview every planned action without touching any file |
| 📊 Progress bar | Live progress bar powered by `rich` (optional) |
| 🗣 Verbose mode | Prints every individual file-move decision |
| 📋 Summary report | Detailed per-folder results table after each run |
| 🖥 Interactive menu | Step-by-step guided menu when launched with no arguments |
| 🛡 Security hardening | Null-byte, traversal, protected-root, and containment checks |
| ⏱ Execution timing | Reports total run time |

---

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- (Optional) [`rich`](https://github.com/Textualize/rich) for coloured output and progress bars:

```bash
pip install rich
```

### Run interactively (recommended)

Double-click the script, or run it with no arguments to launch the guided menu:

```bash
python Balance_Folders.py
```

The menu will walk you through:
1. Choosing a base directory
2. Setting the target file count per folder
3. Toggling dry-run, progress bar, verbose, and summary options
4. A final confirmation before anything is moved

---

## 🖥 CLI Usage

```
python Balance_Folders.py --base <DIR> [options]
```

### Arguments

| Argument | Default | Description |
|---|---|---|
| `--base DIR` | *(required)* | Base directory to scan and reorganise |
| `--target N` | `200` | Number of files per output folder (must be > 0) |
| `--dry-run` | off | Show planned actions without moving or deleting anything |
| `-v` / `--verbose` | off | Print every individual file-move decision |
| `--progress` | off | Show a live progress bar (`rich` required) |
| `-y` / `--yes` | off | Skip the interactive confirmation prompt |
| `--no-summary` | off | Suppress the per-folder summary table at the end |

### Examples

```bash
# Redistribute files in /data/sets, 200 files per folder
python Balance_Folders.py --base /data/sets --target 200

# Preview what would happen (no files moved)
python Balance_Folders.py --base /data/sets --target 200 --dry-run

# Run non-interactively with progress bar and verbose output
python Balance_Folders.py --base . --dry-run --progress -v

# Run silently without confirmation or summary
python Balance_Folders.py --base /data --target 500 -y --no-summary
```

---

## 🔄 How It Works

```
base_dir/
├── some_file_1.jpg
├── subfolder/
│   ├── some_file_2.jpg
│   └── some_file_3.jpg
└── ...
```

1. **Scan** — all files are collected recursively and sorted by path.
2. **Slice** — files are divided into chunks of `TARGET` size.
3. **Move** — each chunk is moved into a numbered folder (`1/`, `2/`, `3/`, …).
4. **Clean up** — any empty folders remaining in the base directory are deleted.

**Result:**

```
base_dir/
├── 1/   ← TARGET files
├── 2/   ← TARGET files
├── 3/   ← TARGET files (may have fewer if total is not a multiple of TARGET)
```

---

## 🛡 Security

The script includes multiple layers of protection before touching any file:

- **Null-byte injection** detection in paths
- **Directory-traversal** sequence detection (including URL-encoded variants)
- **Protected system folder** blocklist (Windows, macOS, Linux)
- **Filesystem root** protection (e.g. `C:\` or `/`)
- **Containment check** — every file must remain under the specified base directory
- **Dangerous filename** filtering (`thumbs.db`, `.htaccess`, `autorun.inf`, etc.)
- **Special file** skipping (devices, sockets, FIFOs)
- **Self-protection** — the script's own directory is never touched

---

## 📋 Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Startup or validation error |
| `2` | One or more file-move failures |

---

## 📦 Dependencies

| Package | Required | Purpose |
|---|---|---|
| `rich` | Optional | Coloured output, progress bar, formatted tables |

All other imports (`os`, `shutil`, `argparse`, `math`, etc.) are part of the Python standard library.

---

## 📄 License

This project is provided as-is. Feel free to use and adapt it.