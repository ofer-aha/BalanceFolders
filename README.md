# BalanceFolders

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
