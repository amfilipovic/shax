# shax

## Overview

`shax` is a Python CLI tool that computes SHA checksums for single files or entire directory trees. It hashes files in parallel, remembers unchanged files between runs, and writes results to the terminal, a manifest file, sidecar files, JSON, or CSV. It can also verify files against existing checksum files and find duplicate files. Terminal and manifest output use the same format as `shasum` and `sha256sum`, so the results work with standard tools.

## Files

1. `shax.py`: The main script containing all logic and the built-in help reference.
2. `~/Library/Caches/shax/hashes.db`: Cache file created automatically to store checksums of unchanged files (`~/.cache/shax/hashes.db` on Linux).

## Dependencies

- **Python** 3.8 or later
- **rich**: Terminal output. Install with:

  ```sh
  pip3 install rich
  ```

  If `pip3` refuses with `externally-managed-environment` (e.g., Homebrew Python), install into a virtual environment instead:

  ```sh
  python3 -m venv ~/.venvs/shax
  ~/.venvs/shax/bin/pip install rich
  ```

## Installation

Run the script directly:

```sh
python3 shax.py
```

Or add an alias to your `.zshrc` to call it from anywhere:

```zsh
alias shax="python3 /path/to/shax.py"
```

When using a virtual environment, point the alias at its Python:

```zsh
alias shax="~/.venvs/shax/bin/python /path/to/shax.py"
```

## Usage

```text
python3 shax.py [options] [files or directories...]
python3 shax.py verify [options] [checksum files or directories...]
python3 shax.py dupes [options] [files or directories...]
python3 shax.py cache [--clear] [--prune]
```

If no target is given, the current directory is used. Subdirectories are searched only with `-r`.

Without a command, `shax` hashes the given files and directories. `verify` checks files against manifests and sidecar files and reports changed, missing, and new files. `dupes` finds files with identical content. `cache` shows, prunes, or clears the incremental cache.

### Options

| Option | Description |
| --- | --- |
| `-a, --algo NAME` | Hash algorithm (default: `sha256`) |
| `-r, --recursive` | Recursively search subdirectories |
| `-d, --depth N` | Recursive search limited to N levels (`2` = one level of subdirectories) |
| `-m, --manifest` | Write one manifest file into the hashed directory (e.g., `SHA256SUMS`) |
| `-o, --output FILE` | Write the manifest to a specific file |
| `-s, --sidecar` | Write a checksum file next to each file (e.g., `report.pdf.sha256`) |
| `-c, --check HASH` | Compare a single file against a known checksum |
| `-f, --force` | Overwrite existing manifest, sidecar, and export files |
| `-t, --timestamp` | Append a timestamp to output filenames |
| `-p, --print` | Print per-file lines even when writing files |
| `-q, --quiet` | Suppress per-file output; show only the summary |
| `-j, --jobs N` | Run N parallel workers (default: CPU count) |
| `-H, --hidden` | Include hidden files and directories |
| `-L, --follow` | Follow symbolic links |
| `-A, --all` | Include hidden, junk, and dev files |
| `--junk` | Include macOS and Windows junk files |
| `--dev` | Include development directories |
| `--ext LIST` | Only hash files with these comma-separated extensions |
| `--include LIST` | Only hash files matching these comma-separated glob patterns |
| `--ignore LIST` | Add comma-separated glob ignore patterns |
| `--min-size SIZE` | Skip files smaller than SIZE (e.g., `500k`, `10M`, `2G`) |
| `--max-size SIZE` | Skip files larger than SIZE |
| `--json FILE` | Export results as JSON (`-` writes to stdout) |
| `--csv FILE` | Export results as CSV (`-` writes to stdout) |
| `--tag` | Use BSD-style lines: `SHA256 (file) = hash` |
| `--dry-run` | Preview what would be hashed without reading any files |
| `--no-cache` | Read every file again and ignore the cache |
| `-v, --verbose` | With `verify`: list files that are OK too |
| `--no-new` | With `verify`: do not report files that are missing from the manifest |
| `--strict` | With `verify`: treat new files as a failure |
| `--clear` | With `cache`: delete the cache |
| `--prune` | With `cache`: remove entries for files that no longer exist |
| `--version` | Print version and exit |
| `-h, --help` | Show help |

### Algorithms

`sha1 sha224 sha256 sha384 sha512 sha512-224 sha512-256 sha3-224 sha3-256 sha3-384 sha3-512`

Short forms such as `256`, `512`, or `3-256` are accepted. Override the default by setting the `SHAX_ALGO` environment variable.

### Default ignores

| Group | Skipped | Include with |
| --- | --- | --- |
| Junk | `.DS_Store`, `._*`, `.Spotlight-V100`, `.Trashes`, `.fseventsd`, `Thumbs.db`, `desktop.ini`, and similar | `--junk` |
| Hidden | Files and directories starting with a dot | `-H` |
| Dev | `.git`, `.svn`, `node_modules`, `__pycache__`, `venv`, `.venv`, `.idea`, `.vscode`, `*.pyc`, and similar | `--dev` |
| Symlinks | Symbolic links to files and directories | `-L` |
| Checksum files | `SHA256SUMS`, `*.sha256`, and similar | always skipped |

### Examples

Hash all files in the current directory:

```sh
python3 shax.py
```

Recursively hash a folder:

```sh
python3 shax.py -r ./documents
```

Hash a single file:

```sh
python3 shax.py report.pdf
```

Recursively hash a folder and write a manifest into it:

```sh
python3 shax.py -r ~/Photos -m
```

Write SHA-512 sidecar files for every video:

```sh
python3 shax.py -r -a sha512 --ext mov,mp4 -s ./footage
```

Hash the current directory and export to JSON:

```sh
python3 shax.py --json hashes.json
```

Check a download against a published checksum:

```sh
python3 shax.py ubuntu.iso -c 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

Dry-run to preview what would be hashed:

```sh
python3 shax.py -r --dry-run ./documents
```

Verify a folder against its manifest:

```sh
python3 shax.py verify ~/Photos
```

Recursively find duplicate files larger than 1 MB:

```sh
python3 shax.py dupes -r --min-size 1M ~/Downloads
```

Pipe the output to standard tools:

```sh
python3 shax.py -r ./release | shasum -a 256 -c
```

## Output

**Per-file lines** (suppressed with `-q`, or when writing files without `-p`):

```text
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  notes.txt
ff2bf0662a4ad957f39b76f749438a9a87d6e150a9f72659807714eabf426136  photos/img_001.raw
```

**Verify lines**:

- Green `✓ OK`: file matches its checksum (shown with `-v`)
- Red `✗ Changed`: file content differs from the recorded checksum
- Yellow `→ Missing`: file is listed but no longer exists
- Cyan `→ New`: file exists but is not listed in the manifest

**Summary** (printed for directory runs):

```text
╭─ shax · sha256 ────────────────────────────────────────────────────╮
│                                                                    │
│   Hashed         184                                               │
│   Cached         1,100                                             │
│   Skipped        14 (junk 3, dev 2, hidden 8, symlinks 1)          │
│   Failed         0                                                 │
│   Size           3.21 GB                                           │
│   Time           1.4s                                              │
│   Speed          2.26 GB/s                                         │
│   Manifest       SHA256SUMS                                        │
│                                                                    │
╰────────────────────────────────────────────────────────────────────╯
```

The exit code is `0` on a clean run, `1` on a checksum mismatch or when `verify` finds changed or missing files, and `2` on errors or unreadable files, making it safe to use in scripts.

**Output file naming**: the manifest is named after the algorithm (`SHA256SUMS`, `SHA512SUMS`, `SHA3-256SUMS`). Sidecar files append the algorithm to the original filename (e.g., `report.pdf` → `report.pdf.sha256`). With `-t`, a timestamp is added (e.g., `SHA256SUMS_20261208-143022`).

## Notes

- Files of 16 KiB and larger are hashed by parallel threads. Smaller files are handled by one dedicated thread, or by a pool of worker processes when there are more than 40,000 of them, because threads do not speed up very small files in Python.
- The cache stores each checksum together with the file's size, modification time, and inode. A file is read again only when one of these changes. Use `--no-cache` to force a full read.
- The cache location can be changed with the `SHAX_CACHE` environment variable. Setting `SHAX_NO_CACHE` disables the cache.
- `verify` and `--check` never use the cache. They always read the file content, so silent corruption is not missed.
- Existing manifest, sidecar, and export files are never overwritten without `-f`. A sidecar that already holds the correct checksum is reported as up to date.
- When the output is piped, only the plain `hash  path` lines are written to stdout. The header, progress bar, and summary go to the terminal and do not end up in the pipe.
- A single file given as the only target prints just its checksum line, without the header and summary.
- Manifest paths are relative to the manifest's directory, so the manifest stays valid when the folder is moved or copied. A manifest written outside the hashed folder with `-o` stores absolute paths.
- A manifest written without `-r` covers only its own directory, and `verify` looks for new files only there. A manifest written with `-r` covers the whole tree.
- `verify` finds checksum files in the given directory. Use `-r` to also pick up manifests and sidecar files in subdirectories.
- Subdirectories that were not searched are counted in the `Skipped` line of the summary.
- Online-only files in cloud folders (e.g., Dropbox, iCloud Drive) are downloaded when they are hashed, because their content has to be read.
- Ignore and include patterns are matched against both the filename and the path relative to the target directory. Matching is case-insensitive.

## Contributions

Contributions are welcome! Feel free to submit issues or pull requests to improve the tool.
