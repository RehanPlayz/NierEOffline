# NieR: Automata Offline Patch Tool

A lightweight, dependency-free Python tool that patches NieR: Automata's executables so you can complete **Ending E** offline.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)

## What This Does

NieR: Automata's true ending (Ending E) normally checks for an online connection to fetch messages from other players. This tool patches that connectivity check so the sequence can proceed completely offline.

## Features

- **Dual Executable Support**: Patches both `NieRAutomata.exe` (DirectX 12) and `NieRAutomataCompat.exe` (DirectX 11 compatibility).
- **Automatic Directory Detection**: Searches the current directory, the tool's own folder (even under Windows "Run as administrator"), and installed Steam libraries (`libraryfolders.vdf` on Windows and Linux / Steam Deck).
- **Windows Double-Click Interactive Menu**: Double-clicking `NierPatch-Windows.exe` opens a clean interactive menu with live status instead of flashing and closing.
- **Safety & Diagnostics**: Validates PE64 headers, detects SteamStub DRM (`.bind` section), creates atomic `.bak` backups, verifies writes, and warns on stale or corrupted backups.
- **Validated Restore**: Restores executables from `.bak` backups even if the original `.exe` was deleted.
- **Zero External Dependencies**: Single-file script using only the Python 3.8+ standard library.

## Supported Executables

| File | Version | Game Build | File Offset |
|---|---|---|---|
| `NieRAutomata.exe` | DirectX 12 | Nov 2026 Steam build | `0x8B65E0` |
| `NieRAutomata.exe` | DirectX 12 | 2021 PC / Steam `v1.02` build | `0x8B6000` |
| `NieRAutomataCompat.exe` | DirectX 11 Compatibility | 2021 PC / Steam `v1.02` build | `0x8AD800` |

> **Game Version & SteamStub DRM Note:**
> - **Nov 2026 Steam update**: Supported for `NieRAutomata.exe` (`0x8B65E0`). This update removed all DRM including SteamStub, so **Steamless is no longer required**. Support for the Nov 2026 `NieRAutomataCompat.exe` build is not yet added (may be added in a future update).
> - **2021 Steam `v1.02` build**: Supported for both `NieRAutomata.exe` (`0x8B6000`) and `NieRAutomataCompat.exe` (`0x8AD800`). On unmodified Steam `v1.02` installs, `NieRAutomata.exe` is wrapped in Valve's **SteamStub** DRM (a `.bind` PE section) and must be unpacked with [Steamless](https://github.com/atom0s/Steamless) first — or you can update the game on Steam to the Nov 2026 DRM-free build. If SteamStub is detected, this tool safely refuses to modify the file and prints step-by-step instructions.

## Quick Start

### Option 1: Prebuilt Executable (Recommended for Windows)

1. Download the binary for your OS from the [Releases](https://github.com/RehanPlayz/NierEOffline/releases) page:
   - Windows: `NierPatch-Windows.exe`
   - Linux: `NierPatch-Linux`
   - macOS: `NierPatch-macOS`
   - Optional: verify integrity against `SHA256SUMS.txt`.
2. **Windows**: Double-click `NierPatch-Windows.exe` (either from anywhere to auto-detect your Steam install, or placed inside your NieR: Automata folder). An interactive menu will display the detected game directory, live patch status, and options to **Patch**, **Restore**, **Refresh status**, or **Change directory**.
3. **Linux / macOS**:
   ```bash
   chmod +x NierPatch-Linux
   ./NierPatch-Linux
   ```

> **Windows SmartScreen / Antivirus Note:** Because `NierPatch-Windows.exe` is an unsigned single-file Nuitka executable that edits `.exe` files, Windows Defender or SmartScreen may flag a false positive. You can verify the binary against `SHA256SUMS.txt`, inspect the source code, or run `NierPatch.py` directly with Python.

### Option 2: Run the Python Script Directly

Requires **Python 3.8+** (no `pip install` needed):

```bash
python NierPatch.py
```

By default, running with no arguments searches in order:
1. Current working directory
2. Folder containing `NierPatch.py` / `NierPatch-Windows.exe`
3. Steam libraries (`SteamPath` registry + `libraryfolders.vdf` on Windows; standard Steam / Steam Deck paths + `libraryfolders.vdf` on Linux)

## Command-Line Usage

```bash
python NierPatch.py [OPTIONS]
```

| Option | Description |
|---|---|
| `-d, --directory DIR` | Directory containing the game executables (overrides auto-detection) |
| `--target EXECUTABLE` | Operate on a single executable (case-insensitive; works with patching, `--status`, and `--restore`) |
| `--status` | Check patch and backup status without modifying files *(mutually exclusive with `--restore` and `-i`)* |
| `--restore` | Restore executable(s) from `.bak` backup files *(mutually exclusive with `--status` and `-i`)* |
| `-i, --interactive` | Launch the interactive menu *(mutually exclusive with `--status` and `--restore`)* |
| `--dry-run` | Preview all planned actions without modifying any files |
| `-v, --verbose` | Print detailed diagnostic output |
| `--no-pause` | Exit immediately without waiting for Enter (useful for scripting on Windows) |
| `--version` | Show tool version and exit |

### Examples

```bash
# Auto-detect and patch all found executables
python NierPatch.py

# Check current patch & backup status
python NierPatch.py --status

# Preview what patching would do without modifying files
python NierPatch.py --dry-run

# Patch only the DirectX 12 executable
python NierPatch.py --target NieRAutomata.exe

# Restore only the DirectX 11 compatibility executable from backup
python NierPatch.py --restore --target NieRAutomataCompat.exe

# Target a specific game directory
python NierPatch.py -d "C:\Games\NieR Automata"

# Launch the interactive menu from a terminal
python NierPatch.py --interactive
```

## Safety Features

- **PE64 Validation**: Verifies `MZ` / `PE\0\0` / PE32+ (`0x20B`) headers before reading or writing offsets.
- **SteamStub Detection**: Inspects PE section headers for `.bind` so packed Steam `v1.02` binaries produce a clear diagnostic instead of a generic mismatch error.
- **Atomic Backups**: Creates `NieRAutomata.exe.bak` and `NieRAutomataCompat.exe.bak` atomically (via a temporary file + replace) before modifying any executable, and warns if an existing backup is corrupted or appears stale.
- **Validated Restore**: Checks that `.bak` files are valid PE64 binaries before restoring, and can restore an executable even if the `.exe` itself was deleted.
- **Idempotent Patching**: Detects already-patched files and verifies bytes immediately after writing.

## Troubleshooting

**Executable appears packed with SteamStub DRM (`.bind` section detected)**
- Either update the game on Steam to the **Nov 2026 build** (which removed SteamStub DRM completely), or unpack your Steam `v1.02` executable with Steamless:
  1. Download [Steamless](https://github.com/atom0s/Steamless/releases).
  2. Extract and run Steamless, then select `NieRAutomata.exe` to unpack it (this creates `NieRAutomata.exe.unpacked.exe` in the same folder).
  3. Back up or move the original `NieRAutomata.exe`, then rename `NieRAutomata.exe.unpacked.exe` to `NieRAutomata.exe`.
  4. Run this patcher again to apply the offline Ending E patch.

**Unexpected bytes at offset `0x8B65E0` / `0x8B6000` / `0x8AD800`**
- Your executable does not match a supported build (for example, the Nov 2026 `NieRAutomataCompat.exe` build, which is not yet supported, or another modified/newer binary). The tool intentionally aborts without changing your files.

**File is in use / Permission denied**
- Close NieR: Automata (and Steam / any mod launchers) completely before patching or restoring.
- Check that the executable is not marked read-only and is not temporarily locked by antivirus software.
- If the game is installed in a protected folder such as `C:\Program Files (x86)\...`, run the tool as Administrator (Windows) or with appropriate permissions (Linux/macOS).

**No NieR: Automata executables found**
- Pass the game folder explicitly with `-d` / `--directory "path/to/NieRAutomata"`, or place the tool inside the game directory.

**Manual Restoration**
- Prefer the built-in restore command:
  ```bash
  python NierPatch.py --restore
  ```
- Or restore manually on Windows (`cmd.exe`):
  ```cmd
  copy /Y NieRAutomata.exe.bak NieRAutomata.exe
  copy /Y NieRAutomataCompat.exe.bak NieRAutomataCompat.exe
  ```
- Or on Linux / macOS:
  ```bash
  cp NieRAutomata.exe.bak NieRAutomata.exe
  cp NieRAutomataCompat.exe.bak NieRAutomataCompat.exe
  ```

## Technical Details

### Patch Bytes

The patch overwrites the beginning of the online-check function so it unconditionally returns `1` (`true`):

| State | Bytes | x86-64 Disassembly / Meaning |
|---|---|---|
| Original | `33 C0 83` | `xor eax, eax` (`33 C0`) followed by the first opcode byte (`83`) of the next instruction |
| Patched | `B0 01 C3` | `mov al, 1` (`B0 01`); `ret` (`C3`) — returns `true` immediately |

### File Offsets

- `NieRAutomata.exe`: `0x8B65E0` (Nov 2026 Steam build) / `0x8B6000` (2021 PC build)
- `NieRAutomataCompat.exe`: `0x8AD800` (2021 PC build; Nov 2026 build not yet added)

## Development

### Running Tests

```bash
git clone https://github.com/RehanPlayz/NierEOffline.git
cd NierEOffline
python -m unittest discover -s tests -v
```

### Building Standalone Executables (Nuitka)

Releases are compiled with [Nuitka](https://nuitka.net/) (matching `.github/workflows/main.yml`):

```bash
pip install "nuitka>=2.5,<3" zstandard ordered-set

# Windows (requires MinGW64 — downloaded automatically with --assume-yes-for-downloads)
python -m nuitka --mode=onefile --mingw64 --assume-yes-for-downloads --remove-output --output-filename=NierPatch.exe NierPatch.py

# Linux (requires patchelf: sudo apt-get install patchelf)
python -m nuitka --mode=onefile --assume-yes-for-downloads --remove-output --output-filename=NierPatch NierPatch.py

# macOS
python -m nuitka --mode=onefile --assume-yes-for-downloads --remove-output --output-filename=NierPatch NierPatch.py
```

## Credits

- **[Lance McDonald](https://x.com/manfightdragon)** — Original reverse-engineering discovery, patch method (`33 C0 83` -> `B0 01 C3`), and `NieRAutomata.exe` offsets: `0x8B6000` for the 2021 build ([original post](https://x.com/manfightdragon/status/1700780120775291189)) and `0x8B65E0` for the Nov 2026 Steam update ([update post](https://x.com/manfightdragon/status/2119697500693238178)).
- **[RehanPlayz](https://github.com/RehanPlayz)** — Located the memory address/offset (`0x8AD800`) for the DirectX 11 compatibility executable (`NieRAutomataCompat.exe`) and created this patching tool.

## License

Licensed under the [MIT License](LICENSE).

---

*"Everything that lives is designed to end."*
