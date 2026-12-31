#!/usr/bin/env python3
"""Offline patcher for NieR: Automata Ending E."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import tempfile
from typing import Dict, List, Optional, Sequence, TextIO, Tuple, Union

# Version info
__version__ = "3.1.0"
__author__ = "RehanPlayz"

_COPY_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_PE_DOS_HEADER_SIZE = 64
_PE_SIGNATURE_AND_COFF_SIZE = 24
_PE_SECTION_HEADER_SIZE = 40
_PE32_PLUS_MAGIC = 0x20B
_PE32_MAGIC = 0x10B
_MAX_PE_SECTIONS = 1024


class PatchConfig:
    """Configuration for patching supported NieR: Automata executables."""

    EXECUTABLES: Dict[str, Dict[str, object]] = {
        "NieRAutomata.exe": {
            "offsets": (
                (0x8B65E0, "Nov 2026 Steam build"),
                (0x8B6000, "2021 PC build"),
            ),
            "description": "DirectX 12 version",
        },
        "NieRAutomataCompat.exe": {
            "offsets": (
                (0x8AD800, "2021 PC build"),
            ),
            "description": "DirectX 11 compatibility version",
        },
    }

    ORIGINAL_BYTES = bytes([0x33, 0xC0, 0x83])
    NEW_BYTES = bytes([0xB0, 0x01, 0xC3])

    @classmethod
    def get_offsets(cls, exe_name: str) -> Tuple[Tuple[int, str], ...]:
        """Return candidate `(offset, build_label)` pairs for a known executable."""
        cfg = cls.EXECUTABLES.get(exe_name)
        if cfg is None:
            return ()
        offsets = cfg.get("offsets")
        if offsets is not None:
            return tuple(offsets)  # type: ignore[arg-type]
        return ()

    @classmethod
    def resolve_target_name(cls, target: str) -> Optional[str]:
        """Resolve a user-supplied target name (case-insensitive) to a canonical key."""
        if not target:
            return None
        candidate = Path(target.strip()).name.lower()
        for exe_name in cls.EXECUTABLES:
            if exe_name.lower() == candidate:
                return exe_name
        return None


class PatchError(Exception):
    """Custom exception for patching and validation errors."""


@dataclass(frozen=True)
class PEInfo:
    """Summary of PE32+ header and section inspection."""

    is_valid_pe64: bool
    reason: Optional[str] = None
    sections: Tuple[str, ...] = ()
    has_steamstub: bool = False
    file_size: int = 0


@dataclass(frozen=True)
class PatchCheckResult:
    """Result of inspecting an executable's patch status."""

    status: str  # patched, unpatched, steamstub, unknown, invalid_offset, invalid_pe
    current_bytes: Optional[bytes] = None
    pe_info: Optional[PEInfo] = None
    detail: Optional[str] = None
    matched_offset: Optional[int] = None
    build_label: Optional[str] = None


# ---------------------------------------------------------------------------
# Console encoding, symbol, and ANSI color helpers
# ---------------------------------------------------------------------------


def configure_stdio() -> None:
    """Prevent UnicodeEncodeError on legacy/non-UTF-8 consoles (e.g. Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="replace")
            except Exception:
                pass


def supports_unicode(stream: Optional[TextIO] = None) -> bool:
    """Return True if the target stream can encode basic Unicode status symbols."""
    target = stream if stream is not None else sys.stdout
    encoding = getattr(target, "encoding", None) or "ascii"
    try:
        "✓✗⚠•".encode(encoding)
        return True
    except (LookupError, UnicodeEncodeError):
        return False


def _enable_windows_vt100(stream: Optional[TextIO] = None) -> bool:
    """Attempt to enable ANSI/VT100 processing on Windows stdout/stderr."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        std_handle = -12 if stream is sys.stderr else -11
        enable_vt = 0x0004
        handle = kernel32.GetStdHandle(std_handle)
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    except Exception:
        return False


def supports_color(stream: Optional[TextIO] = None) -> bool:
    """Return True when ANSI colors are safe to emit on the given stream."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    target = stream if stream is not None else sys.stdout
    try:
        if not target.isatty():
            return False
    except Exception:
        return False
    if sys.platform == "win32":
        if os.environ.get("WT_SESSION") or os.environ.get("ANSICON"):
            return True
        return _enable_windows_vt100(target)
    return True


def safe_print(message: str = "", file: Optional[TextIO] = None) -> None:
    """Print text without ever raising UnicodeEncodeError on narrow encodings."""
    target = file if file is not None else sys.stdout
    try:
        print(message, file=target)
    except UnicodeEncodeError:
        encoding = getattr(target, "encoding", None) or "ascii"
        sanitized = message.encode(encoding, errors="replace").decode(
            encoding, errors="replace"
        )
        print(sanitized, file=target)


class ConsoleUI:
    """Small formatting helper for encoding-safe icons and optional ANSI colors."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    CYAN = "\033[36m"

    def __init__(
        self,
        stdout: Optional[TextIO] = None,
        stderr: Optional[TextIO] = None,
    ) -> None:
        self.stdout = stdout if stdout is not None else sys.stdout
        self.stderr = stderr if stderr is not None else sys.stderr
        self.use_unicode = supports_unicode(self.stdout)
        self.use_color = supports_color(self.stdout)
        self.use_err_color = supports_color(self.stderr)

    def style(self, text: str, *codes: str, stderr: bool = False) -> str:
        enabled = self.use_err_color if stderr else self.use_color
        if not enabled or not codes:
            return text
        return f"{''.join(codes)}{text}{self.RESET}"

    def icon(self, kind: str) -> str:
        if self.use_unicode:
            mapping = {
                "ok": "✓",
                "unpatched": "•",
                "warn": "⚠",
                "error": "✗",
                "info": "i",
            }
            return mapping.get(kind, "?")
        mapping_ascii = {
            "ok": "[OK]",
            "unpatched": "[--]",
            "warn": "[!]",
            "error": "[X]",
            "info": "[i]",
        }
        return mapping_ascii.get(kind, "[?]")

    def write(self, message: str = "") -> None:
        safe_print(message, file=self.stdout)

    def write_err(self, message: str = "") -> None:
        safe_print(message, file=self.stderr)


# ---------------------------------------------------------------------------
# PE64 inspection & file safety utilities
# ---------------------------------------------------------------------------


def inspect_pe64(file_path: Path) -> PEInfo:
    """Validate basic PE32+ (64-bit Windows PE) headers and inspect section names."""
    try:
        with open(file_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            file_size = f.tell()

            if file_size == 0:
                return PEInfo(False, "File is empty (0 bytes)", file_size=0)
            if file_size < _PE_DOS_HEADER_SIZE:
                return PEInfo(
                    False,
                    f"File too small to be a PE executable ({file_size} bytes)",
                    file_size=file_size,
                )

            f.seek(0)
            dos_header = f.read(_PE_DOS_HEADER_SIZE)
            if len(dos_header) < _PE_DOS_HEADER_SIZE or dos_header[:2] != b"MZ":
                return PEInfo(
                    False,
                    "Missing MZ header (not a Windows executable)",
                    file_size=file_size,
                )

            e_lfanew = struct.unpack_from("<I", dos_header, 0x3C)[0]
            if e_lfanew + _PE_SIGNATURE_AND_COFF_SIZE > file_size:
                return PEInfo(
                    False,
                    f"PE header offset (0x{e_lfanew:X}) is outside file bounds",
                    file_size=file_size,
                )

            f.seek(e_lfanew)
            pe_and_coff = f.read(_PE_SIGNATURE_AND_COFF_SIZE)
            if len(pe_and_coff) < _PE_SIGNATURE_AND_COFF_SIZE or pe_and_coff[:4] != b"PE\x00\x00":
                return PEInfo(
                    False,
                    "Missing PE signature (not a valid Windows PE executable)",
                    file_size=file_size,
                )

            _, num_sections, _, _, _, opt_header_size, _ = struct.unpack_from(
                "<HHIIIHH", pe_and_coff, 4
            )
            opt_header_offset = e_lfanew + _PE_SIGNATURE_AND_COFF_SIZE
            if opt_header_size < 2 or opt_header_offset + opt_header_size > file_size:
                return PEInfo(
                    False,
                    "Invalid or truncated PE optional header",
                    file_size=file_size,
                )

            f.seek(opt_header_offset)
            magic_bytes = f.read(2)
            if len(magic_bytes) < 2:
                return PEInfo(False, "Truncated PE optional header", file_size=file_size)

            magic = struct.unpack("<H", magic_bytes)[0]
            if magic == _PE32_MAGIC:
                return PEInfo(
                    False,
                    "32-bit PE executable (expected 64-bit PE32+)",
                    file_size=file_size,
                )
            if magic != _PE32_PLUS_MAGIC:
                return PEInfo(
                    False,
                    f"Unsupported PE optional header magic: 0x{magic:X}",
                    file_size=file_size,
                )

            sections: List[str] = []
            section_table_offset = opt_header_offset + opt_header_size
            full_section_table_size = num_sections * _PE_SECTION_HEADER_SIZE
            if section_table_offset + full_section_table_size > file_size:
                return PEInfo(
                    False,
                    "Truncated PE section table",
                    file_size=file_size,
                )
            capped_sections = min(num_sections, _MAX_PE_SECTIONS)
            section_table_size = capped_sections * _PE_SECTION_HEADER_SIZE
            if section_table_size > 0:
                f.seek(section_table_offset)
                raw_sections = f.read(section_table_size)
                if len(raw_sections) < section_table_size:
                    return PEInfo(
                        False,
                        "Truncated PE section table",
                        file_size=file_size,
                    )
                for idx in range(capped_sections):
                    start = idx * _PE_SECTION_HEADER_SIZE
                    name_bytes = raw_sections[start : start + 8]
                    name = name_bytes.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    sections.append(name)

            has_steamstub = any(sec.lower() == ".bind" for sec in sections)
            return PEInfo(
                is_valid_pe64=True,
                sections=tuple(sections),
                has_steamstub=has_steamstub,
                file_size=file_size,
            )
    except OSError as exc:
        raise PatchError(format_file_error(file_path, "read", exc)) from exc


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(_COPY_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def format_file_error(path: Path, action: str, exc: OSError) -> str:
    """Format an OSError into actionable guidance for Windows/Linux/macOS users."""
    winerror = getattr(exc, "winerror", None)
    err = exc.errno

    is_readonly = False
    try:
        if path.exists() and path.is_file():
            is_readonly = not bool(os.stat(path).st_mode & stat.S_IWRITE)
    except OSError:
        pass

    if winerror in (32, 33):
        guidance = (
            "File is currently in use by another process. "
            "Close NieR: Automata (and any overlays or antivirus scans) and try again."
        )
    elif isinstance(exc, PermissionError) or winerror == 5 or err in (errno.EACCES, errno.EPERM):
        if is_readonly:
            guidance = (
                "Permission denied because the file is marked read-only. "
                "Remove the read-only attribute from the file and try again."
            )
        else:
            guidance = (
                "Permission denied. Make sure NieR: Automata is closed, check that the file "
                "is not read-only or blocked by antivirus, or run this tool as Administrator."
            )
    elif err == errno.ENOSPC or winerror == 112:
        guidance = "Not enough disk space available."
    elif isinstance(exc, FileNotFoundError):
        guidance = "File not found."
    else:
        guidance = str(exc)

    return f"Failed to {action} '{path}': {guidance}"


def atomic_copy_file(src: Path, dst: Path) -> None:
    """Atomically copy `src` to `dst` using a temp file in `dst.parent` + os.replace()."""
    tmp_path: Optional[Path] = None
    try:
        try:
            src_file = open(src, "rb")
        except OSError as exc:
            raise PatchError(format_file_error(src, "read", exc)) from exc

        with src_file:
            try:
                tmp_file = tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=str(dst.parent),
                    prefix=f".{dst.name}.",
                    suffix=".tmp",
                    delete=False,
                )
            except OSError as exc:
                raise PatchError(format_file_error(dst, "write", exc)) from exc

            tmp_path = Path(tmp_file.name)
            with tmp_file:
                while True:
                    try:
                        chunk = src_file.read(_COPY_CHUNK_SIZE)
                    except OSError as exc:
                        raise PatchError(format_file_error(src, "read", exc)) from exc
                    if not chunk:
                        break
                    try:
                        tmp_file.write(chunk)
                    except OSError as exc:
                        raise PatchError(format_file_error(dst, "write", exc)) from exc
                try:
                    tmp_file.flush()
                    os.fsync(tmp_file.fileno())
                except OSError as exc:
                    raise PatchError(format_file_error(dst, "write", exc)) from exc

        try:
            shutil.copystat(src, tmp_path)
        except OSError:
            # Metadata preservation is best-effort on restricted filesystems.
            pass

        try:
            os.replace(tmp_path, dst)
        except OSError as exc:
            raise PatchError(format_file_error(dst, "write", exc)) from exc
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                os.chmod(tmp_path, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                pass
            try:
                tmp_path.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Tool directory, Steam auto-detection, and Windows double-click detection
# ---------------------------------------------------------------------------


def _is_onefile_binary() -> bool:
    """Return True when running inside a Nuitka or PyInstaller onefile wrapper."""
    if os.environ.get("NUITKA_ONEFILE_PARENT"):
        return True
    compiled = globals().get("__compiled__")
    if compiled is not None and getattr(compiled, "onefile", False):
        return True
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return True
    return False


def get_tool_directory() -> Path:
    """Return the real directory holding this script or compiled executable.

    Handles Nuitka `--onefile` (where `__file__` points to a temp directory),
    Nuitka standalone, PyInstaller, and direct Python script execution.
    """
    nuitka_parent = os.environ.get("NUITKA_ONEFILE_PARENT")
    if nuitka_parent:
        return Path(nuitka_parent).resolve()

    compiled = globals().get("__compiled__")
    if compiled is not None:
        containing_dir = getattr(compiled, "containing_dir", None)
        if containing_dir:
            return Path(containing_dir).resolve()
        if sys.argv and sys.argv[0]:
            return Path(sys.argv[0]).resolve().parent

    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent

    return Path(__file__).resolve().parent


def is_windows_double_click() -> bool:
    """Return True if launched directly via Windows Explorer double-click."""
    if sys.platform != "win32":
        return False
    try:
        if not (sys.stdin and sys.stdout and sys.stdin.isatty() and sys.stdout.isatty()):
            return False
    except Exception:
        return False

    try:
        import ctypes

        buf = (ctypes.c_uint32 * 4)()
        count = ctypes.windll.kernel32.GetConsoleProcessList(buf, 4)
        # Nuitka/PyInstaller onefile wrappers attach both bootstrapper and child to the console.
        max_standalone = 2 if _is_onefile_binary() else 1
        return 1 <= count <= max_standalone
    except Exception:
        return False


def parse_steam_library_folders(vdf_content: str) -> List[Path]:
    """Parse Steam `libraryfolders.vdf` content and return deduplicated library paths."""
    paths: List[Path] = []
    seen = set()

    def _add(raw_path: str) -> None:
        unescaped = raw_path.replace("\\\\", "\\").strip()
        if not unescaped:
            return
        key = unescaped.lower()
        if key not in seen:
            seen.add(key)
            paths.append(Path(unescaped))

    # Modern VDF format: "path"  "C:\\Program Files (x86)\\Steam"
    for match in re.finditer(r'"path"\s+"([^"]+)"', vdf_content, flags=re.IGNORECASE):
        _add(match.group(1))

    # Legacy VDF format: "1"  "D:\\SteamLibrary"
    for match in re.finditer(r'"\d+"\s+"([^"]+)"', vdf_content):
        candidate = match.group(1)
        if "/" in candidate or "\\" in candidate or ":" in candidate:
            _add(candidate)

    return paths


def _get_steam_roots() -> List[Path]:
    """Locate potential Steam installation roots for the current platform."""
    roots: List[Path] = []
    seen = set()

    def _add_root(path: Path) -> None:
        key = str(path).lower()
        if key not in seen:
            seen.add(key)
            roots.append(path)

    if sys.platform == "win32":
        try:
            import winreg  # type: ignore[import-not-found]

            reg_locations = (
                (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
            )
            for hive, subkey, value_name in reg_locations:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        value, _ = winreg.QueryValueEx(key, value_name)
                        if isinstance(value, str) and value.strip():
                            _add_root(Path(value))
                except OSError:
                    continue
        except ImportError:
            pass

        for default_dir in (
            Path(r"C:\Program Files (x86)\Steam"),
            Path(r"C:\Program Files\Steam"),
        ):
            _add_root(default_dir)
    elif sys.platform.startswith("linux"):
        home = Path.home()
        for candidate in (
            home / ".local" / "share" / "Steam",
            home / ".steam" / "steam",
            home / ".steam" / "root",
            home / ".var" / "app" / "com.valvesoftware.Steam" / ".local" / "share" / "Steam",
        ):
            _add_root(candidate)
    elif sys.platform == "darwin":
        _add_root(Path.home() / "Library" / "Application Support" / "Steam")

    return [root for root in roots if root.is_dir()]


def find_steam_game_directories(
    steam_roots: Optional[Sequence[Path]] = None,
    include_backups: bool = False,
) -> List[Path]:
    """Discover NieR: Automata game directories across Steam libraries."""
    roots = list(steam_roots) if steam_roots is not None else _get_steam_roots()
    libraries: List[Path] = []
    seen_libs = set()

    def _add_lib(path: Path) -> None:
        key = str(path).lower()
        if key not in seen_libs:
            seen_libs.add(key)
            libraries.append(path)

    for root in roots:
        _add_lib(root)
        for vdf_rel in (
            Path("steamapps") / "libraryfolders.vdf",
            Path("config") / "libraryfolders.vdf",
        ):
            vdf_path = root / vdf_rel
            if vdf_path.is_file():
                try:
                    content = vdf_path.read_text(encoding="utf-8", errors="replace")
                    for lib in parse_steam_library_folders(content):
                        _add_lib(lib)
                except OSError:
                    continue

    found_dirs: List[Path] = []
    seen_dirs = set()
    for lib in libraries:
        for folder_name in ("NieRAutomata", "NieR Automata"):
            game_dir = lib / "steamapps" / "common" / folder_name
            if not game_dir.is_dir():
                continue
            resolved = game_dir.resolve()
            key = str(resolved).lower()
            if key in seen_dirs:
                continue
            if directory_has_targets(resolved, include_backups=include_backups):
                seen_dirs.add(key)
                found_dirs.append(resolved)

    return found_dirs


def directory_has_targets(directory: Path, include_backups: bool = False) -> bool:
    """Return True if `directory` contains any supported NieR executable (or `.bak`)."""
    if not directory.is_dir():
        return False
    for exe_name in PatchConfig.EXECUTABLES:
        exe_path = directory / exe_name
        if exe_path.is_file():
            return True
        if include_backups and NieRPatcher.get_backup_path(exe_path).is_file():
            return True
    return False


# ---------------------------------------------------------------------------
# Core Patcher
# ---------------------------------------------------------------------------


class NieRPatcher:
    """Main patcher class for NieR: Automata executables."""

    def __init__(
        self,
        verbose: bool = False,
        dry_run: bool = False,
        ui: Optional[ConsoleUI] = None,
    ) -> None:
        self.verbose = verbose
        self.dry_run = dry_run
        self.config = PatchConfig
        self.ui = ui if ui is not None else ConsoleUI()

    @staticmethod
    def get_backup_path(file_path: Path) -> Path:
        """Return the backup file path (`<exe>.bak`) for `file_path`."""
        return Path(f"{file_path}.bak")

    def log(self, message: str, force: bool = False) -> None:
        """Log an informational message when verbose mode or force is enabled."""
        if self.verbose or force:
            prefix = self.ui.style("[INFO]", self.ui.CYAN)
            self.ui.write(f"{prefix} {message}")

    def error(self, message: str) -> None:
        """Print an error message to stderr."""
        prefix = self.ui.style("[ERROR]", self.ui.RED, self.ui.BOLD, stderr=True)
        self.ui.write_err(f"{prefix} {message}")

    def warning(self, message: str) -> None:
        """Print a warning message to stdout."""
        prefix = self.ui.style("[WARN]", self.ui.YELLOW, self.ui.BOLD)
        self.ui.write(f"{prefix} {message}")

    def resolve_directory(
        self,
        directory: Optional[Path] = None,
        include_backups: bool = False,
    ) -> Tuple[Optional[Path], str, List[Path]]:
        """Resolve game directory: explicit -> CWD -> tool dir -> Steam libraries."""
        if directory is not None:
            directory = directory.expanduser()
            if not directory.exists():
                raise PatchError(f"Directory does not exist: {directory}")
            if not directory.is_dir():
                raise PatchError(f"Path is not a directory: {directory}")
            return directory.resolve(), "specified directory", [directory.resolve()]

        searched: List[Path] = []

        cwd = Path.cwd().resolve()
        searched.append(cwd)
        if directory_has_targets(cwd, include_backups=include_backups):
            return cwd, "current directory", searched

        tool_dir = get_tool_directory()
        if tool_dir != cwd:
            searched.append(tool_dir)
            if directory_has_targets(tool_dir, include_backups=include_backups):
                return tool_dir, "tool directory", searched

        steam_dirs = find_steam_game_directories(include_backups=include_backups)
        for steam_dir in steam_dirs:
            if steam_dir not in searched:
                searched.append(steam_dir)
            return steam_dir, "Steam library (auto-detected)", searched

        return None, "none", searched

    def find_executables(self, directory: Optional[Path] = None) -> Dict[str, Path]:
        """Find supported NieR: Automata executables in the given directory."""
        if directory is None:
            resolved, _, _ = self.resolve_directory(None, include_backups=False)
            if resolved is None:
                return {}
            directory = resolved
        elif not directory.is_dir():
            return {}

        found_exes: Dict[str, Path] = {}
        for exe_name, info in self.config.EXECUTABLES.items():
            exe_path = directory / exe_name
            if exe_path.is_file():
                found_exes[exe_name] = exe_path
                self.log(f"Found {exe_name} ({info['description']})")
        return found_exes

    def find_backups(self, directory: Path) -> Dict[str, Path]:
        """Find all supported executables that have a `.bak` file in `directory`."""
        found: Dict[str, Path] = {}
        if not directory.is_dir():
            return found
        for exe_name in self.config.EXECUTABLES:
            exe_path = directory / exe_name
            backup_path = self.get_backup_path(exe_path)
            if backup_path.exists() or backup_path.is_symlink():
                found[exe_name] = exe_path
        return found

    def create_backup(self, file_path: Path) -> Path:
        """Create an atomic `.bak` backup of `file_path`, validating any existing `.bak`."""
        backup_path = self.get_backup_path(file_path)

        if backup_path.exists() or backup_path.is_symlink():
            if backup_path.is_dir():
                raise PatchError(
                    f"Backup path '{backup_path}' is a directory; cannot create or use backup."
                )

            try:
                pe_info = inspect_pe64(backup_path)
            except PatchError as exc:
                self.warning(
                    f"Existing backup '{backup_path.name}' could not be read ({exc}). "
                    "Keeping existing file; delete or move it if you want a fresh backup."
                )
                return backup_path

            if not pe_info.is_valid_pe64:
                self.warning(
                    f"Existing backup '{backup_path.name}' appears corrupted or invalid "
                    f"({pe_info.reason}). Keeping existing file; delete or move it first "
                    "if you want a fresh backup."
                )
                return backup_path

            try:
                src_size = file_path.stat().st_size
                if pe_info.file_size != src_size or compute_sha256(backup_path) != compute_sha256(file_path):
                    self.warning(
                        f"Existing backup '{backup_path.name}' differs from the current unpatched "
                        f"'{file_path.name}' (it may be stale from an older game version). "
                        "Keeping existing backup; delete or move it first if you want a fresh backup."
                    )
                else:
                    self.log(f"Backup already exists and matches current file: {backup_path}")
            except OSError as exc:
                self.warning(f"Could not compare existing backup '{backup_path.name}': {exc}")
            return backup_path

        if self.dry_run:
            self.log(f"[DRY RUN] Would create backup: {backup_path}", force=True)
            return backup_path

        atomic_copy_file(file_path, backup_path)
        if backup_path.stat().st_size != file_path.stat().st_size:
            raise PatchError(
                f"Backup size verification failed for '{backup_path.name}'"
            )
        self.log(f"Backup created: {backup_path}", force=True)
        return backup_path

    @staticmethod
    def _normalize_offsets(
        offset: Union[int, Sequence[Tuple[int, str]]],
    ) -> Tuple[Tuple[int, str], ...]:
        if isinstance(offset, int):
            return ((offset, ""),)
        return tuple((int(off), str(label)) for off, label in offset)

    def check_patch_status(
        self, file_path: Path, offset: Union[int, Sequence[Tuple[int, str]]]
    ) -> PatchCheckResult:
        """Inspect PE64 validity, SteamStub presence, and patch bytes across candidate offsets."""
        pe_info = inspect_pe64(file_path)
        if not pe_info.is_valid_pe64:
            return PatchCheckResult(
                status="invalid_pe",
                pe_info=pe_info,
                detail=pe_info.reason,
            )

        candidates = self._normalize_offsets(offset)
        patch_len = len(self.config.ORIGINAL_BYTES)
        in_bounds = [
            (off, label)
            for off, label in candidates
            if 0 <= off and off + patch_len <= pe_info.file_size
        ]

        if not in_bounds:
            checked = ", ".join(f"0x{off:X}" for off, _ in candidates)
            return PatchCheckResult(
                status="invalid_offset",
                pe_info=pe_info,
                detail=(
                    f"Offset(s) {checked} outside file bounds "
                    f"(file size: {pe_info.file_size} bytes)"
                ),
            )

        inspected: List[Tuple[int, str, bytes]] = []
        try:
            with open(file_path, "rb") as f:
                for off, label in in_bounds:
                    f.seek(off)
                    inspected.append((off, label, f.read(patch_len)))
        except OSError as exc:
            raise PatchError(format_file_error(file_path, "read", exc)) from exc

        patched_matches = [item for item in inspected if item[2] == self.config.NEW_BYTES]
        unpatched_matches = [item for item in inspected if item[2] == self.config.ORIGINAL_BYTES]

        if len(patched_matches) == 1 and not unpatched_matches:
            matched_off, matched_label, current_bytes = patched_matches[0]
            return PatchCheckResult(
                status="patched",
                current_bytes=current_bytes,
                pe_info=pe_info,
                matched_offset=matched_off,
                build_label=matched_label or None,
            )

        if len(unpatched_matches) == 1 and not patched_matches:
            matched_off, matched_label, current_bytes = unpatched_matches[0]
            return PatchCheckResult(
                status="unpatched",
                current_bytes=current_bytes,
                pe_info=pe_info,
                matched_offset=matched_off,
                build_label=matched_label or None,
            )

        if len(patched_matches) + len(unpatched_matches) > 1:
            matched_desc = ", ".join(
                f"0x{off:X} ({raw.hex().upper()})"
                for off, _, raw in (patched_matches + unpatched_matches)
            )
            return PatchCheckResult(
                status="unknown",
                pe_info=pe_info,
                detail=(
                    f"Ambiguous match across multiple known offsets ({matched_desc}). "
                    "Refusing to patch to avoid corrupting the executable."
                ),
            )

        found_summary = ", ".join(
            f"0x{off:X}={raw.hex().upper()}" for off, _, raw in inspected
        )
        expected_orig = self.config.ORIGINAL_BYTES.hex().upper()
        expected_new = self.config.NEW_BYTES.hex().upper()
        first_bytes = inspected[0][2]

        if pe_info.has_steamstub:
            exe_name = file_path.name
            unpacked_name = f"{exe_name}.unpacked.exe"
            return PatchCheckResult(
                status="steamstub",
                current_bytes=first_bytes,
                pe_info=pe_info,
                detail=(
                    f"{exe_name} is packed with SteamStub DRM (.bind section detected; "
                    f"checked {found_summary}).\n"
                    "How to unpack before patching (or update to the Nov 2026 Steam build, "
                    "which removed SteamStub):\n"
                    "  1. Download Steamless: https://github.com/atom0s/Steamless/releases\n"
                    f"  2. Run Steamless and unpack {exe_name} "
                    f"(this creates {unpacked_name} in the same folder).\n"
                    f"  3. Back up or move the original {exe_name}, then rename "
                    f"{unpacked_name} to {exe_name}.\n"
                    "  4. Run this patcher again to apply the offline Ending E patch."
                ),
            )

        extra_note = ""
        if file_path.name.lower() == "nierautomatacompat.exe":
            extra_note = (
                " Note: the Nov 2026 Steam build offset for NieRAutomataCompat.exe "
                "is not yet supported (may be added in a future update)."
            )

        return PatchCheckResult(
            status="unknown",
            current_bytes=first_bytes,
            pe_info=pe_info,
            detail=(
                f"Unexpected bytes at {found_summary} "
                f"(expected {expected_orig} or {expected_new}). "
                "This may be an unsupported or updated game build."
                f"{extra_note}"
            ),
        )

    def apply_patch(
        self, file_path: Path, offset: Union[int, Sequence[Tuple[int, str]]]
    ) -> str:
        """Apply the patch to `file_path` at the matching offset.

        Returns one of: `"patched"`, `"already_patched"`, `"dry_run"`.
        Raises `PatchError` on any validation or I/O error.
        """
        result = self.check_patch_status(file_path, offset)

        if result.status == "patched":
            build_info = f" ({result.build_label})" if result.build_label else ""
            self.log(f"{file_path.name}{build_info} is already patched", force=True)
            return "already_patched"
        if result.status == "invalid_pe":
            raise PatchError(
                f"{file_path.name} is not a valid 64-bit Windows executable ({result.detail})"
            )
        if result.status == "invalid_offset":
            raise PatchError(result.detail or "Patch offset is outside file bounds")
        if result.status in ("steamstub", "unknown") or result.matched_offset is None:
            raise PatchError(result.detail or f"Cannot patch {file_path.name}: {result.status}")

        target_offset = result.matched_offset
        build_prefix = f"{result.build_label}, " if result.build_label else ""

        # Create (or validate existing) backup before modifying the binary.
        self.create_backup(file_path)

        if self.dry_run:
            self.log(
                f"[DRY RUN] Would patch {file_path.name} ({build_prefix}offset 0x{target_offset:X}: "
                f"{self.config.ORIGINAL_BYTES.hex().upper()} -> "
                f"{self.config.NEW_BYTES.hex().upper()})",
                force=True,
            )
            return "dry_run"

        try:
            with open(file_path, "r+b") as f:
                f.seek(target_offset)
                current = f.read(len(self.config.ORIGINAL_BYTES))
                if current != self.config.ORIGINAL_BYTES:
                    raise PatchError(
                        f"File contents changed unexpectedly before write at offset 0x{target_offset:X}"
                    )
                f.seek(target_offset)
                written = f.write(self.config.NEW_BYTES)
                if written != len(self.config.NEW_BYTES):
                    raise PatchError("Incomplete write while applying patch")
                f.flush()
                os.fsync(f.fileno())
        except PatchError:
            raise
        except OSError as exc:
            raise PatchError(format_file_error(file_path, "patch", exc)) from exc

        verify = self.check_patch_status(file_path, target_offset)
        if verify.status == "patched":
            self.log(
                f"Patch applied and verified for {file_path.name} "
                f"({build_prefix}offset 0x{target_offset:X})",
                force=True,
            )
            return "patched"

        # Best-effort rollback if verification failed unexpectedly.
        try:
            with open(file_path, "r+b") as f:
                f.seek(target_offset)
                f.write(self.config.ORIGINAL_BYTES)
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            pass
        raise PatchError(
            f"Patch verification failed for {file_path.name}; "
            f"backup is available at {self.get_backup_path(file_path)}"
        )

    def restore_backup(
        self,
        file_path: Path,
        offset: Optional[Union[int, Sequence[Tuple[int, str]]]] = None,
    ) -> bool:
        """Validate `.bak` and restore `file_path` from it."""
        backup_path = self.get_backup_path(file_path)

        if backup_path.is_symlink() and not backup_path.exists():
            self.error(f"Backup is a broken symlink: {backup_path}")
            return False
        if not backup_path.exists():
            self.error(f"Backup not found: {backup_path}")
            return False
        if not backup_path.is_file():
            self.error(f"Backup path is not a regular file: {backup_path}")
            return False

        try:
            pe_info = inspect_pe64(backup_path)
        except PatchError as exc:
            self.error(f"Cannot validate backup '{backup_path.name}': {exc}")
            return False

        if not pe_info.is_valid_pe64:
            self.error(
                f"Refusing to restore '{file_path.name}': backup '{backup_path.name}' "
                f"is not a valid 64-bit Windows executable ({pe_info.reason})"
            )
            return False

        if offset is None:
            resolved_offsets = self.config.get_offsets(file_path.name)
            if resolved_offsets:
                offset = resolved_offsets

        if offset is not None:
            try:
                bak_status = self.check_patch_status(backup_path, offset)
                if bak_status.status == "patched":
                    self.warning(
                        f"Backup '{backup_path.name}' already appears to be patched; "
                        "restoring it anyway."
                    )
            except PatchError:
                pass

        if self.dry_run:
            self.log(
                f"[DRY RUN] Would restore {file_path.name} from {backup_path.name}",
                force=True,
            )
            return True

        try:
            atomic_copy_file(backup_path, file_path)
            self.log(f"Restored {file_path.name} from {backup_path.name}", force=True)
            return True
        except PatchError as exc:
            self.error(str(exc))
            return False

    def _validate_target(self, target_exe: Optional[str]) -> Optional[str]:
        """Resolve `--target` or print a helpful error and raise PatchError."""
        if target_exe is None:
            return None
        canonical = self.config.resolve_target_name(target_exe)
        if canonical is None:
            supported = ", ".join(self.config.EXECUTABLES.keys())
            raise PatchError(
                f"Unsupported executable target '{target_exe}'. Supported targets: {supported}"
            )
        return canonical

    def _print_not_found(
        self, searched: Sequence[Path], looking_for_backups: bool = False
    ) -> None:
        if looking_for_backups:
            self.error("No NieR: Automata backup files (.bak) found.")
            expected = ", ".join(f"{name}.bak" for name in self.config.EXECUTABLES)
        else:
            self.error("No NieR: Automata executables found.")
            expected = ", ".join(self.config.EXECUTABLES.keys())

        if searched:
            searched_str = ", ".join(str(p) for p in searched)
            self.ui.write(f"Searched: {searched_str}")
        self.ui.write(f"Expected files: {expected}")
        self.ui.write("Tip: Place this tool in your NieR: Automata folder or use --directory <DIR>.")

    def show_status(
        self,
        directory: Optional[Path] = None,
        target_exe: Optional[str] = None,
    ) -> bool:
        """Display patch and backup status for found executables."""
        try:
            canonical_target = self._validate_target(target_exe)
            resolved_dir, source, searched = self.resolve_directory(
                directory, include_backups=True
            )
        except PatchError as exc:
            self.error(str(exc))
            return False

        if resolved_dir is None:
            self._print_not_found(searched, looking_for_backups=False)
            return False

        if canonical_target is not None:
            exe_path = resolved_dir / canonical_target
            bak_path = self.get_backup_path(exe_path)
            if not exe_path.is_file() and not (bak_path.exists() or bak_path.is_symlink()):
                self.error(
                    f"Target '{canonical_target}' (and its backup) not found in: {resolved_dir}"
                )
                return False
            targets = {canonical_target: exe_path}
        else:
            targets = {}
            for exe_name in self.config.EXECUTABLES:
                exe_path = resolved_dir / exe_name
                bak_path = self.get_backup_path(exe_path)
                if exe_path.is_file() or bak_path.exists() or bak_path.is_symlink():
                    targets[exe_name] = exe_path

        if not targets:
            self._print_not_found(searched, looking_for_backups=False)
            return False

        self.ui.write(f"Directory: {resolved_dir} ({source})")
        self.ui.write("Patch Status:")
        self.ui.write("-" * 60)

        had_error = False
        for exe_name, exe_path in targets.items():
            info = self.config.EXECUTABLES[exe_name]
            offsets = self.config.get_offsets(exe_name)
            description = str(info["description"])
            backup_path = self.get_backup_path(exe_path)
            backup_label = self._describe_backup(backup_path)

            if not exe_path.is_file():
                icon = self.ui.style(self.ui.icon("warn"), self.ui.YELLOW)
                label = self.ui.style("MISSING", self.ui.YELLOW, self.ui.BOLD)
                self.ui.write(
                    f"  {icon} {exe_name} ({description}): {label}  [Backup: {backup_label}]"
                )
                if backup_label == "valid":
                    self.ui.write(
                        "      Executable is missing; run --restore to recover from backup."
                    )
                else:
                    self.ui.write(
                        "      Executable is missing and backup is not usable; "
                        "verify game files via Steam to recover."
                    )
                continue

            try:
                res = self.check_patch_status(exe_path, offsets)
            except PatchError as exc:
                had_error = True
                icon = self.ui.style(self.ui.icon("error"), self.ui.RED)
                label = self.ui.style("ERROR", self.ui.RED, self.ui.BOLD)
                self.ui.write(
                    f"  {icon} {exe_name} ({description}): {label}  [Backup: {backup_label}]"
                )
                self.ui.write(f"      {exc}")
                continue

            status_styles = {
                "patched": ("ok", self.ui.GREEN),
                "unpatched": ("unpatched", self.ui.CYAN),
                "steamstub": ("warn", self.ui.YELLOW),
                "unknown": ("warn", self.ui.YELLOW),
                "invalid_offset": ("error", self.ui.RED),
                "invalid_pe": ("error", self.ui.RED),
            }
            icon_key, color = status_styles.get(res.status, ("info", ""))
            icon = self.ui.style(self.ui.icon(icon_key), color)
            status_text = self.ui.style(res.status.upper(), color, self.ui.BOLD)
            build_suffix = f", {res.build_label}" if res.build_label else ""

            self.ui.write(
                f"  {icon} {exe_name} ({description}{build_suffix}): "
                f"{status_text}  [Backup: {backup_label}]"
            )
            if res.detail:
                for line in res.detail.splitlines():
                    self.ui.write(f"      {line}")
            if self.verbose and res.current_bytes is not None:
                shown_offset = (
                    f"0x{res.matched_offset:X}"
                    if res.matched_offset is not None
                    else ", ".join(f"0x{off:X}" for off, _ in offsets)
                )
                self.ui.write(
                    f"      Offset: {shown_offset} | Bytes: {res.current_bytes.hex().upper()}"
                )

        return not had_error

    def _describe_backup(self, backup_path: Path) -> str:
        if backup_path.is_symlink() and not backup_path.exists():
            return "broken symlink"
        if not backup_path.exists():
            return "none"
        if not backup_path.is_file():
            return "invalid (not a file)"
        try:
            pe = inspect_pe64(backup_path)
        except PatchError:
            return "unreadable"
        if not pe.is_valid_pe64:
            return f"corrupt ({pe.reason})"
        return "valid"

    def patch_all(
        self,
        directory: Optional[Path] = None,
        target_exe: Optional[str] = None,
    ) -> bool:
        """Patch all found executables or a specific target."""
        try:
            canonical_target = self._validate_target(target_exe)
            resolved_dir, source, searched = self.resolve_directory(
                directory, include_backups=False
            )
        except PatchError as exc:
            self.error(str(exc))
            return False

        if resolved_dir is None:
            self._print_not_found(searched, looking_for_backups=False)
            return False

        self.log(f"Using directory: {resolved_dir} ({source})", force=True)
        found_exes = self.find_executables(resolved_dir)

        if canonical_target is not None:
            if canonical_target not in found_exes:
                self.error(
                    f"Target executable '{canonical_target}' not found in: {resolved_dir}"
                )
                return False
            found_exes = {canonical_target: found_exes[canonical_target]}

        if not found_exes:
            self._print_not_found(searched, looking_for_backups=False)
            return False

        patched_count = 0
        already_patched_count = 0
        dry_run_count = 0
        failed_count = 0

        for exe_name, exe_path in found_exes.items():
            try:
                self.log(f"Processing {exe_name}...", force=True)
                offsets = self.config.get_offsets(exe_name)
                outcome = self.apply_patch(exe_path, offsets)
                if outcome == "patched":
                    patched_count += 1
                elif outcome == "already_patched":
                    already_patched_count += 1
                elif outcome == "dry_run":
                    dry_run_count += 1
            except PatchError as exc:
                failed_count += 1
                self.error(f"Failed to patch {exe_name}: {exc}")
            except Exception as exc:
                failed_count += 1
                self.error(f"Unexpected error while patching {exe_name}: {exc}")

        total = len(found_exes)
        ok_count = patched_count + already_patched_count + dry_run_count

        if self.dry_run:
            if failed_count == 0:
                icon = self.ui.style(self.ui.icon("ok"), self.ui.GREEN)
                self.ui.write(
                    f"\n{icon} [DRY RUN] Preview complete: {dry_run_count} would be patched, "
                    f"{already_patched_count} already patched (no files were modified)."
                )
                return True
            icon = self.ui.style(self.ui.icon("error"), self.ui.RED)
            self.ui.write(
                f"\n{icon} [DRY RUN] Preview found issues: {ok_count}/{total} ready, "
                f"{failed_count}/{total} failed (no files were modified)."
            )
            return False

        if failed_count == 0:
            icon = self.ui.style(self.ui.icon("ok"), self.ui.GREEN)
            self.ui.write(
                f"\n{icon} Successfully processed {ok_count}/{total} executable(s) "
                f"({patched_count} patched, {already_patched_count} already patched)."
            )
            self.ui.write("You can now enjoy NieR: Automata Ending E offline!")
            return True

        icon = self.ui.style(self.ui.icon("error"), self.ui.RED)
        self.ui.write(
            f"\n{icon} Patching finished with errors: "
            f"{ok_count}/{total} succeeded, {failed_count}/{total} failed."
        )
        return False

    def restore_all(
        self,
        directory: Optional[Path] = None,
        target_exe: Optional[str] = None,
    ) -> bool:
        """Restore executables from `.bak` backup files (even if `.exe` was deleted)."""
        try:
            canonical_target = self._validate_target(target_exe)
            resolved_dir, source, searched = self.resolve_directory(
                directory, include_backups=True
            )
        except PatchError as exc:
            self.error(str(exc))
            return False

        if resolved_dir is None:
            self._print_not_found(searched, looking_for_backups=True)
            return False

        self.log(f"Using directory: {resolved_dir} ({source})", force=True)

        if canonical_target is not None:
            targets = {canonical_target: resolved_dir / canonical_target}
        else:
            targets = self.find_backups(resolved_dir)

        if not targets:
            self._print_not_found(searched, looking_for_backups=True)
            return False

        success_count = 0
        failed_count = 0
        for exe_name, exe_path in targets.items():
            offsets = self.config.get_offsets(exe_name)
            if self.restore_backup(exe_path, offset=offsets):
                success_count += 1
            else:
                failed_count += 1

        total = len(targets)
        if self.dry_run:
            if failed_count == 0:
                icon = self.ui.style(self.ui.icon("ok"), self.ui.GREEN)
                self.ui.write(
                    f"\n{icon} [DRY RUN] Preview: {success_count}/{total} executable(s) "
                    "would be restored from backup (no files were modified)."
                )
                return True
            icon = self.ui.style(self.ui.icon("error"), self.ui.RED)
            self.ui.write(
                f"\n{icon} [DRY RUN] Preview found issues: {success_count}/{total} valid, "
                f"{failed_count}/{total} failed (no files were modified)."
            )
            return False

        if failed_count == 0 and success_count > 0:
            icon = self.ui.style(self.ui.icon("ok"), self.ui.GREEN)
            self.ui.write(
                f"\n{icon} Restored {success_count}/{total} executable(s) from backup."
            )
            return True

        icon = self.ui.style(self.ui.icon("error"), self.ui.RED)
        self.ui.write(
            f"\n{icon} Restore finished with errors: "
            f"{success_count}/{total} restored, {failed_count}/{total} failed."
        )
        return False


# ---------------------------------------------------------------------------
# Interactive Menu (for Windows double-click or explicit -i/--interactive)
# ---------------------------------------------------------------------------


def _prompt_input(prompt: str) -> Optional[str]:
    """Read a line from stdin, returning None on EOF or Ctrl+C."""
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return None


def _pause_for_exit(ui: ConsoleUI) -> None:
    """Pause so a standalone Windows console window does not close before output is read."""
    ui.write("")
    _prompt_input("Press Enter to exit...")


def run_interactive_menu(
    patcher: NieRPatcher,
    initial_directory: Optional[Path] = None,
    target_exe: Optional[str] = None,
    pause_on_exit: bool = False,
) -> int:
    """Run a simple interactive menu showing live executable status."""
    ui = patcher.ui
    try:
        patcher._validate_target(target_exe)
    except PatchError as exc:
        patcher.error(str(exc))
        if pause_on_exit:
            _pause_for_exit(ui)
        return 1

    current_dir = initial_directory
    explicit_exit = False

    while True:
        ui.write("")
        ui.write("=" * 60)
        ui.write(f"  NieR: Automata Offline Patch Tool  v{__version__}")
        ui.write("=" * 60)

        try:
            resolved_dir, source, _ = patcher.resolve_directory(
                current_dir, include_backups=True
            )
        except PatchError as exc:
            patcher.error(str(exc))
            resolved_dir = None
            source = "none"

        if resolved_dir is not None and directory_has_targets(
            resolved_dir, include_backups=True
        ):
            patcher.show_status(current_dir, target_exe=target_exe)
        elif resolved_dir is not None:
            ui.write(f"Directory: {resolved_dir} ({source})")
            ui.write("  No NieR: Automata executables or backups found in this folder.")
            ui.write("  Use option 4 to enter your NieR: Automata game folder.")
        else:
            ui.write("Directory: (not found)")
            ui.write("  Use option 4 to enter your NieR: Automata game folder.")

        ui.write("")
        ui.write("Actions:")
        ui.write("  1) Patch executables")
        ui.write("  2) Restore from backup")
        ui.write("  3) Refresh status")
        ui.write("  4) Change directory")
        ui.write("  5) Exit")
        ui.write("")

        choice = _prompt_input("Select an option [1-5]: ")
        if choice is None:
            ui.write("\nExiting.")
            break

        action_dir = current_dir if current_dir is not None else resolved_dir
        choice = choice.strip().lower()
        if choice in ("1", "p", "patch"):
            ui.write("")
            patcher.patch_all(action_dir, target_exe=target_exe)
        elif choice in ("2", "r", "restore"):
            ui.write("")
            patcher.restore_all(action_dir, target_exe=target_exe)
        elif choice in ("3", "s", "status", "refresh"):
            continue
        elif choice in ("4", "d", "dir", "directory"):
            entered = _prompt_input("Enter path to NieR: Automata folder (blank to auto-detect): ")
            if entered is None:
                continue
            cleaned = entered.strip().strip('"').strip("'")
            if not cleaned:
                current_dir = None
                ui.write("Reset to automatic directory detection.")
            else:
                candidate = Path(cleaned).expanduser()
                if candidate.is_dir():
                    current_dir = candidate.resolve()
                else:
                    patcher.error(f"Directory does not exist: {candidate}")
        elif choice in ("5", "q", "quit", "exit"):
            explicit_exit = True
            break
        else:
            patcher.warning(f"Invalid option: '{choice}'. Please choose 1-5.")

    if pause_on_exit and not explicit_exit:
        _pause_for_exit(ui)
    return 0


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description="NieR: Automata Offline Patch Tool - Enable Ending E while offline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python NierPatch.py                              # Patch all found executables
  python NierPatch.py -v                           # Verbose output
  python NierPatch.py --dry-run                    # Preview changes without modifying files
  python NierPatch.py --target NieRAutomata.exe    # Patch only NieRAutomata.exe
  python NierPatch.py --status                     # Check patch & backup status
  python NierPatch.py --restore                    # Restore executables from .bak backups
  python NierPatch.py -d "C:\\Games\\NieRAutomata"   # Specify game directory
  python NierPatch.py --interactive                # Open interactive menu
        """,
    )

    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Enable detailed verbose output"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be done without modifying any files",
    )
    parser.add_argument(
        "--target",
        metavar="EXECUTABLE",
        help="Target a specific executable (case-insensitive; works with patch, --status, and --restore)",
    )
    parser.add_argument(
        "-d",
        "--directory",
        metavar="DIR",
        type=Path,
        help="Directory containing the game executables (default: auto-detect)",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="Do not pause before exiting (useful on Windows)",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--status",
        action="store_true",
        help="Check patch and backup status of found executables",
    )
    mode_group.add_argument(
        "--restore",
        action="store_true",
        help="Restore executables from .bak backup files",
    )
    mode_group.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Launch interactive menu",
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Main CLI entry point."""
    configure_stdio()
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    parser = build_parser()
    args = parser.parse_args(raw_argv)

    ui = ConsoleUI()
    patcher = NieRPatcher(verbose=args.verbose, dry_run=args.dry_run, ui=ui)

    double_clicked = len(raw_argv) == 0 and is_windows_double_click()
    should_pause = double_clicked and not args.no_pause

    try:
        if args.interactive or double_clicked:
            return run_interactive_menu(
                patcher,
                initial_directory=args.directory,
                target_exe=args.target,
                pause_on_exit=should_pause,
            )

        if args.status:
            ok = patcher.show_status(args.directory, target_exe=args.target)
            return 0 if ok else 1

        if args.restore:
            ok = patcher.restore_all(args.directory, target_exe=args.target)
            return 0 if ok else 1

        ok = patcher.patch_all(args.directory, target_exe=args.target)
        return 0 if ok else 1

    except KeyboardInterrupt:
        warn_icon = ui.style(ui.icon("warn"), ui.YELLOW)
        ui.write(f"\n{warn_icon} Operation cancelled by user.")
        if should_pause:
            _pause_for_exit(ui)
        return 1
    except Exception as exc:
        patcher.error(f"Unexpected error: {exc}")
        if args.verbose:
            import traceback

            traceback.print_exc()
        if should_pause:
            _pause_for_exit(ui)
        return 1


if __name__ == "__main__":
    sys.exit(main())
