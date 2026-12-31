#!/usr/bin/env python3
"""Unit tests for NierPatch.py (stdlib unittest, zero external dependencies)."""

from __future__ import annotations

import errno
import io
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

# Allow importing NierPatch from repo root regardless of CWD.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import NierPatch  # noqa: E402


def build_synthetic_pe64(
    path: Path,
    offset: int,
    patch_bytes: bytes,
    sections: tuple = (".text", ".rdata", ".data"),
    pe_magic: int = 0x20B,
) -> Path:
    """Create a minimal structurally valid PE64 binary with `patch_bytes` at `offset`."""
    e_lfanew = 0x80
    opt_header_size = 0xF0  # Standard PE32+ optional header size
    num_sections = len(sections)
    min_header_end = e_lfanew + 24 + opt_header_size + num_sections * 40
    total_size = max(min_header_end, offset + len(patch_bytes) + 16)

    with open(path, "wb") as f:
        # DOS header
        dos_header = bytearray(64)
        dos_header[0:2] = b"MZ"
        struct.pack_into("<I", dos_header, 0x3C, e_lfanew)
        f.write(dos_header)

        # PE signature + COFF header
        f.seek(e_lfanew)
        f.write(b"PE\x00\x00")
        coff = struct.pack(
            "<HHIIIHH",
            0x8664,  # Machine: AMD64
            num_sections,
            0,  # TimeDateStamp
            0,  # PointerToSymbolTable
            0,  # NumberOfSymbols
            opt_header_size,
            0x0022,  # Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        )
        f.write(coff)

        # Optional header magic
        opt_header = bytearray(opt_header_size)
        struct.pack_into("<H", opt_header, 0, pe_magic)
        f.write(opt_header)

        # Section headers (40 bytes each)
        for sec_name in sections:
            sec_header = bytearray(40)
            encoded = sec_name.encode("ascii")[:8]
            sec_header[0 : len(encoded)] = encoded
            f.write(sec_header)

        # Extend file sparsely to required size and write target bytes
        f.seek(total_size - 1)
        f.write(b"\x00")
        f.seek(offset)
        f.write(patch_bytes)

    return path


class NarrowEncodingStream:
    """Simulated stdout/stderr that strictly enforces a narrow encoding (e.g. cp1252/ascii)."""

    def __init__(self, encoding: str = "cp1252", is_tty: bool = False) -> None:
        self.encoding = encoding
        self._is_tty = is_tty
        self._buf = io.BytesIO()

    def write(self, data: str) -> int:
        encoded = data.encode(self.encoding, errors="strict")
        self._buf.write(encoded)
        return len(data)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return self._is_tty

    def getvalue(self) -> str:
        return self._buf.getvalue().decode(self.encoding, errors="replace")


class TestPEInspection(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_pe64_and_sections(self) -> None:
        exe = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
            sections=(".text", ".rdata", ".data"),
        )
        info = NierPatch.inspect_pe64(exe)
        self.assertTrue(info.is_valid_pe64)
        self.assertFalse(info.has_steamstub)
        self.assertEqual(info.sections, (".text", ".rdata", ".data"))

    def test_detects_steamstub_bind_section(self) -> None:
        exe = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            b"\xAA\xBB\xCC",
            sections=(".text", ".rdata", ".bind"),
        )
        info = NierPatch.inspect_pe64(exe)
        self.assertTrue(info.is_valid_pe64)
        self.assertTrue(info.has_steamstub)

    def test_empty_file_does_not_crash(self) -> None:
        empty = self.root / "NieRAutomata.exe"
        empty.write_bytes(b"")
        info = NierPatch.inspect_pe64(empty)
        self.assertFalse(info.is_valid_pe64)
        self.assertIn("empty", (info.reason or "").lower())

    def test_short_and_non_pe_files_rejected(self) -> None:
        short = self.root / "short.exe"
        short.write_bytes(b"MZ123")
        self.assertFalse(NierPatch.inspect_pe64(short).is_valid_pe64)

        not_pe = self.root / "text.exe"
        not_pe.write_bytes(b"not a windows executable" * 20)
        info = NierPatch.inspect_pe64(not_pe)
        self.assertFalse(info.is_valid_pe64)
        self.assertIn("MZ", info.reason or "")

    def test_pe32_rejected_as_non_64bit(self) -> None:
        exe32 = build_synthetic_pe64(
            self.root / "pe32.exe",
            0x1000,
            b"\x33\xC0\x83",
            pe_magic=0x10B,
        )
        info = NierPatch.inspect_pe64(exe32)
        self.assertFalse(info.is_valid_pe64)
        self.assertIn("32-bit", info.reason or "")

    def test_truncated_section_table_rejected_and_refused_by_restore(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.NEW_BYTES,
        )
        bak = NierPatch.NieRPatcher.get_backup_path(dx12)
        build_synthetic_pe64(
            bak,
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
            sections=(".text", ".rdata", ".bind"),
        )
        # Truncate inside the 3-section header table (0x80 + 24 + 0xF0 = 0x188; full table ends at 0x200)
        with open(bak, "r+b") as f:
            f.truncate(0x188 + 60)

        info = NierPatch.inspect_pe64(bak)
        self.assertFalse(info.is_valid_pe64)
        self.assertIn("section table", (info.reason or "").lower())

        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))
        self.assertFalse(patcher.restore_all(self.root))
        self.assertIn("Refusing to restore", err.getvalue())
        self.assertEqual(patcher.check_patch_status(dx12, 0x8B6000).status, "patched")


class TestPatchAndRestore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_patcher(self, verbose: bool = False, dry_run: bool = False):
        out = io.StringIO()
        err = io.StringIO()
        ui = NierPatch.ConsoleUI(stdout=out, stderr=err)
        patcher = NierPatch.NieRPatcher(verbose=verbose, dry_run=dry_run, ui=ui)
        return patcher, out, err

    def test_patch_both_executables_and_idempotent_rerun(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        dx11 = build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        patcher, out, err = self._make_patcher()
        self.assertTrue(patcher.patch_all(self.root))
        self.assertEqual(err.getvalue(), "")

        # Verify patched bytes and backups
        for exe, offset in ((dx12, 0x8B6000), (dx11, 0x8AD800)):
            with open(exe, "rb") as f:
                f.seek(offset)
                self.assertEqual(f.read(3), NierPatch.PatchConfig.NEW_BYTES)
            bak = NierPatch.NieRPatcher.get_backup_path(exe)
            self.assertTrue(bak.is_file())
            with open(bak, "rb") as f:
                f.seek(offset)
                self.assertEqual(f.read(3), NierPatch.PatchConfig.ORIGINAL_BYTES)

        # Ensure no leftover atomic temp files
        self.assertEqual(list(self.root.glob("*.tmp")), [])

        # Re-run should be idempotent and keep original backup intact
        bak_sha_before = NierPatch.compute_sha256(NierPatch.NieRPatcher.get_backup_path(dx12))
        self.assertTrue(patcher.patch_all(self.root))
        bak_sha_after = NierPatch.compute_sha256(NierPatch.NieRPatcher.get_backup_path(dx12))
        self.assertEqual(bak_sha_before, bak_sha_after)
        self.assertIn("already patched", out.getvalue())

    def test_steamstub_diagnostic_refuses_to_patch(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            b"\xDE\xAD\xBE",
            sections=(".text", ".rdata", ".bind"),
        )
        patcher, _, err = self._make_patcher()
        self.assertFalse(patcher.patch_all(self.root))
        err_text = err.getvalue()
        self.assertIn("SteamStub", err_text)
        self.assertIn("https://github.com/atom0s/Steamless/releases", err_text)
        self.assertIn("NieRAutomata.exe.unpacked.exe", err_text)
        self.assertIn("rename", err_text)
        self.assertIn("Run this patcher again", err_text)
        self.assertFalse(NierPatch.NieRPatcher.get_backup_path(dx12).exists())

    def test_unknown_bytes_without_steamstub_mentions_updated_build(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            b"\x90\x90\x90",
            sections=(".text", ".rdata"),
        )
        patcher, _, err = self._make_patcher()
        self.assertFalse(patcher.patch_all(self.root))
        self.assertIn("909090", err.getvalue())
        self.assertIn("updated game build", err.getvalue())
        self.assertFalse(NierPatch.NieRPatcher.get_backup_path(dx12).exists())

    def test_patch_nov_2026_steam_build_offset_and_restore(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B65E0,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
            sections=(".text", ".rdata", ".data"),
        )
        # Put distinct unrelated bytes at the 2021 offset to ensure it stays untouched.
        with open(dx12, "r+b") as f:
            f.seek(0x8B6000)
            f.write(b"\x11\x22\x33")

        patcher, out, err = self._make_patcher(verbose=True)
        self.assertTrue(patcher.show_status(self.root))
        self.assertIn("Nov 2026 Steam build", out.getvalue())
        self.assertIn("0x8B65E0", out.getvalue())

        self.assertTrue(patcher.patch_all(self.root))
        self.assertEqual(err.getvalue(), "")
        with open(dx12, "rb") as f:
            f.seek(0x8B65E0)
            self.assertEqual(f.read(3), NierPatch.PatchConfig.NEW_BYTES)
            f.seek(0x8B6000)
            self.assertEqual(f.read(3), b"\x11\x22\x33")

        # Idempotent second run
        self.assertTrue(patcher.patch_all(self.root))
        self.assertIn("already patched", out.getvalue())

        # Restore back to original
        self.assertTrue(patcher.restore_all(self.root))
        with open(dx12, "rb") as f:
            f.seek(0x8B65E0)
            self.assertEqual(f.read(3), NierPatch.PatchConfig.ORIGINAL_BYTES)

    def test_ambiguous_multi_offset_match_refuses_to_patch(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B65E0,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        with open(dx12, "r+b") as f:
            f.seek(0x8B6000)
            f.write(NierPatch.PatchConfig.ORIGINAL_BYTES)

        patcher, _, err = self._make_patcher()
        self.assertFalse(patcher.patch_all(self.root))
        self.assertIn("Ambiguous match", err.getvalue())
        self.assertFalse(NierPatch.NieRPatcher.get_backup_path(dx12).exists())

    def test_compat_unknown_bytes_notes_nov_2026_not_yet_supported(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            b"\x90\x90\x90",
        )
        patcher, _, err = self._make_patcher()
        self.assertFalse(patcher.patch_all(self.root))
        self.assertIn("Nov 2026", err.getvalue())
        self.assertIn("not yet supported", err.getvalue())

    def test_valid_pe_too_short_for_offset(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x1000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        patcher, _, err = self._make_patcher()
        self.assertFalse(patcher.patch_all(self.root))
        self.assertIn("outside file bounds", err.getvalue())

    def test_partial_failure_returns_false(self) -> None:
        # One valid exe, one corrupted/unknown exe -> must return False (exit code 1)
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            b"\x11\x22\x33",
        )
        patcher, out, err = self._make_patcher()
        self.assertFalse(patcher.patch_all(self.root))
        self.assertIn("1/2 succeeded, 1/2 failed", out.getvalue())
        self.assertIn("NieRAutomataCompat.exe", err.getvalue())

    def test_stale_and_corrupt_existing_backup_warnings(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        bak = NierPatch.NieRPatcher.get_backup_path(dx12)

        # Case 1: Stale valid PE64 backup (different contents)
        build_synthetic_pe64(
            bak,
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
            sections=(".text", ".old"),
        )
        stale_sha = NierPatch.compute_sha256(bak)
        patcher, out, _ = self._make_patcher()
        self.assertTrue(patcher.patch_all(self.root))
        self.assertIn("differs from the current unpatched", out.getvalue())
        # Must NOT clobber existing backup
        self.assertEqual(NierPatch.compute_sha256(bak), stale_sha)

        # Case 2: Corrupt (0-byte) backup on Compat exe
        dx11 = build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        bak11 = NierPatch.NieRPatcher.get_backup_path(dx11)
        bak11.write_bytes(b"")
        patcher2, out2, _ = self._make_patcher()
        self.assertTrue(patcher2.patch_all(self.root, target_exe="NieRAutomataCompat.exe"))
        self.assertIn("corrupted or invalid", out2.getvalue())
        self.assertEqual(bak11.read_bytes(), b"")

    def test_restore_works_when_exe_deleted(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        patcher, _, _ = self._make_patcher()
        self.assertTrue(patcher.patch_all(self.root))

        # Delete the exe while keeping .bak
        dx12.unlink()
        self.assertFalse(dx12.exists())

        patcher2, out2, err2 = self._make_patcher()
        self.assertTrue(patcher2.restore_all(self.root))
        self.assertEqual(err2.getvalue(), "")
        self.assertTrue(dx12.is_file())
        self.assertEqual(patcher2.check_patch_status(dx12, 0x8B6000).status, "unpatched")
        self.assertIn("Restored 1/1", out2.getvalue())

    def test_restore_refuses_corrupt_backup_and_fails_when_missing(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.NEW_BYTES,
        )
        # No backups at all -> must fail (exit 1)
        patcher, _, err = self._make_patcher()
        self.assertFalse(patcher.restore_all(self.root))
        self.assertIn("No NieR: Automata backup files", err.getvalue())

        # Corrupt backup -> must refuse to overwrite working exe
        bak = NierPatch.NieRPatcher.get_backup_path(dx12)
        bak.write_bytes(b"corrupted garbage")
        patcher2, _, err2 = self._make_patcher()
        self.assertFalse(patcher2.restore_all(self.root))
        self.assertIn("Refusing to restore", err2.getvalue())
        self.assertEqual(patcher2.check_patch_status(dx12, 0x8B6000).status, "patched")

    def test_restore_honors_case_insensitive_target(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        dx11 = build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        patcher, _, _ = self._make_patcher()
        self.assertTrue(patcher.patch_all(self.root))

        # Restore ONLY dx12 with lowercase target
        patcher2, _, err2 = self._make_patcher()
        self.assertTrue(patcher2.restore_all(self.root, target_exe="nierautomata.exe"))
        self.assertEqual(err2.getvalue(), "")
        self.assertEqual(patcher2.check_patch_status(dx12, 0x8B6000).status, "unpatched")
        self.assertEqual(patcher2.check_patch_status(dx11, 0x8AD800).status, "patched")

    def test_dry_run_prints_actions_without_verbose_and_leaves_files_untouched(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        patcher, out, err = self._make_patcher(verbose=False, dry_run=True)
        self.assertTrue(patcher.patch_all(self.root))
        self.assertEqual(err.getvalue(), "")
        output = out.getvalue()
        self.assertIn("[DRY RUN] Would create backup", output)
        self.assertIn("[DRY RUN] Would patch NieRAutomata.exe", output)
        self.assertIn("no files were modified", output)
        self.assertFalse(NierPatch.NieRPatcher.get_backup_path(dx12).exists())
        self.assertEqual(patcher.check_patch_status(dx12, 0x8B6000).status, "unpatched")

        # Also test --restore --dry-run
        bak = NierPatch.NieRPatcher.get_backup_path(dx12)
        build_synthetic_pe64(bak, 0x8B6000, NierPatch.PatchConfig.ORIGINAL_BYTES)
        build_synthetic_pe64(dx12, 0x8B6000, NierPatch.PatchConfig.NEW_BYTES)
        patcher2, out2, err2 = self._make_patcher(verbose=False, dry_run=True)
        self.assertTrue(patcher2.restore_all(self.root))
        self.assertEqual(err2.getvalue(), "")
        self.assertIn("[DRY RUN] Would restore NieRAutomata.exe", out2.getvalue())
        self.assertIn("no files were modified", out2.getvalue())
        self.assertEqual(patcher2.check_patch_status(dx12, 0x8B6000).status, "patched")


class TestCLIAndStatus(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_mutually_exclusive_modes_rejected(self) -> None:
        parser = NierPatch.build_parser()
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as ctx:
                parser.parse_args(["--status", "--restore"])
            self.assertEqual(ctx.exception.code, 2)

            with self.assertRaises(SystemExit) as ctx2:
                parser.parse_args(["--status", "-i"])
            self.assertEqual(ctx2.exception.code, 2)

    def test_version_flag(self) -> None:
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout):
            with self.assertRaises(SystemExit) as ctx:
                NierPatch.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("3.1.0", stdout.getvalue())

    def test_nonexistent_directory_error_shows_path(self) -> None:
        missing = self.root / "does_not_exist"
        stderr = io.StringIO()
        with mock.patch("sys.stderr", stderr):
            rc = NierPatch.main(["-d", str(missing)])
        self.assertEqual(rc, 1)
        self.assertIn(str(missing), stderr.getvalue())
        self.assertNotIn("current directory", stderr.getvalue())

    def test_unsupported_target_lists_valid_targets(self) -> None:
        stderr = io.StringIO()
        with mock.patch("sys.stderr", stderr):
            rc = NierPatch.main(["-d", str(self.root), "--target", "NotAGame.exe"])
        self.assertEqual(rc, 1)
        self.assertIn("NieRAutomata.exe", stderr.getvalue())
        self.assertIn("NieRAutomataCompat.exe", stderr.getvalue())

    def test_status_honors_target_and_shows_backup_state(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.NEW_BYTES,
        )
        build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout):
            rc = NierPatch.main(
                ["--status", "-d", str(self.root), "--target", "nierautomata.exe"]
            )
        self.assertEqual(rc, 0)
        text = stdout.getvalue()
        self.assertIn("NieRAutomata.exe", text)
        self.assertIn("PATCHED", text)
        self.assertIn("[Backup: none]", text)
        self.assertNotIn("NieRAutomataCompat.exe", text)

    def test_status_shows_missing_exe_when_backup_exists(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe.bak",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout):
            rc = NierPatch.main(["--status", "-d", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertIn("MISSING", stdout.getvalue())
        self.assertIn("[Backup: valid]", stdout.getvalue())


class TestEncodingAndColors(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cp1252_and_ascii_streams_never_crash(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        for enc in ("cp1252", "ascii"):
            out = NarrowEncodingStream(encoding=enc)
            err = NarrowEncodingStream(encoding=enc)
            ui = NierPatch.ConsoleUI(stdout=out, stderr=err)  # type: ignore[arg-type]
            self.assertFalse(ui.use_unicode)
            patcher = NierPatch.NieRPatcher(ui=ui)
            self.assertTrue(patcher.show_status(self.root))
            self.assertTrue(patcher.patch_all(self.root))
            self.assertTrue(patcher.restore_all(self.root))
            self.assertEqual(err.getvalue(), "")
            self.assertIn("[OK]", out.getvalue())

    def test_no_color_env_disables_ansi(self) -> None:
        tty_stream = NarrowEncodingStream(encoding="utf-8", is_tty=True)
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            self.assertFalse(NierPatch.supports_color(tty_stream))  # type: ignore[arg-type]


class TestDiscoveryAndNuitka(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_parse_steam_library_folders_modern_and_legacy(self) -> None:
        vdf = r'''
        "libraryfolders"
        {
            "0"
            {
                "path"      "C:\\Program Files (x86)\\Steam"
                "apps"
                {
                    "524220"    "49123456789"
                }
            }
            "1"
            {
                "path"      "D:\\SteamLibrary"
            }
            "2"     "/mnt/games/SteamLibrary"
        }
        '''
        libs = NierPatch.parse_steam_library_folders(vdf)
        self.assertEqual(
            libs,
            [
                Path(r"C:\Program Files (x86)\Steam"),
                Path(r"D:\SteamLibrary"),
                Path("/mnt/games/SteamLibrary"),
            ],
        )

    def test_find_steam_game_directories_via_vdf(self) -> None:
        steam_root = self.root / "Steam"
        lib2 = self.root / "SecondLibrary"
        game_dir = lib2 / "steamapps" / "common" / "NieRAutomata"
        game_dir.mkdir(parents=True)
        build_synthetic_pe64(
            game_dir / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )

        vdf_dir = steam_root / "steamapps"
        vdf_dir.mkdir(parents=True)
        vdf_content = f'"libraryfolders"\n{{\n  "0" {{ "path" "{lib2}" }}\n}}\n'
        (vdf_dir / "libraryfolders.vdf").write_text(vdf_content, encoding="utf-8")

        found = NierPatch.find_steam_game_directories(steam_roots=[steam_root])
        self.assertEqual(found, [game_dir.resolve()])

    def test_get_tool_directory_nuitka_onefile_and_compiled(self) -> None:
        fake_dir = (self.root / "nuitka_parent").resolve()
        fake_dir.mkdir()

        with mock.patch.dict(os.environ, {"NUITKA_ONEFILE_PARENT": str(fake_dir)}):
            self.assertEqual(NierPatch.get_tool_directory(), fake_dir)

        fake_compiled = types.SimpleNamespace(containing_dir=str(fake_dir), onefile=True)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NUITKA_ONEFILE_PARENT", None)
            with mock.patch.dict(NierPatch.__dict__, {"__compiled__": fake_compiled}):
                self.assertEqual(NierPatch.get_tool_directory(), fake_dir)
                self.assertTrue(NierPatch._is_onefile_binary())

    def test_get_tool_directory_pyinstaller_frozen(self) -> None:
        fake_dir = (self.root / "pyinstaller_dir").resolve()
        fake_dir.mkdir()
        fake_exe = fake_dir / "NierPatch.exe"
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NUITKA_ONEFILE_PARENT", None)
            with mock.patch.object(sys, "frozen", True, create=True):
                with mock.patch.object(sys, "executable", str(fake_exe)):
                    self.assertEqual(NierPatch.get_tool_directory(), fake_dir)

    def test_directory_resolution_falls_back_to_tool_dir(self) -> None:
        empty_cwd = (self.root / "system32").resolve()
        tool_dir = (self.root / "game_folder").resolve()
        empty_cwd.mkdir()
        tool_dir.mkdir()
        build_synthetic_pe64(
            tool_dir / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        patcher = NierPatch.NieRPatcher(
            ui=NierPatch.ConsoleUI(stdout=io.StringIO(), stderr=io.StringIO())
        )
        with mock.patch.object(Path, "cwd", return_value=empty_cwd):
            with mock.patch.object(NierPatch, "get_tool_directory", return_value=tool_dir):
                resolved, source, searched = patcher.resolve_directory()
        self.assertEqual(resolved, tool_dir)
        self.assertEqual(source, "tool directory")
        self.assertIn(empty_cwd, searched)
        self.assertIn(tool_dir, searched)


class TestErrorFormattingAndInteractive(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_format_file_error_variants(self) -> None:
        target = self.root / "NieRAutomata.exe"
        target.write_bytes(b"data")

        # Simulated Windows sharing violation (WinError 32)
        sharing_err = OSError("sharing violation")
        sharing_err.winerror = 32  # type: ignore[attr-defined]
        msg_lock = NierPatch.format_file_error(target, "patch", sharing_err)
        self.assertIn("Close NieR: Automata", msg_lock)

        # Read-only file PermissionError
        os.chmod(target, stat.S_IREAD)
        try:
            msg_ro = NierPatch.format_file_error(
                target, "patch", PermissionError(errno.EACCES, "denied")
            )
            self.assertIn("read-only", msg_ro)
        finally:
            os.chmod(target, stat.S_IREAD | stat.S_IWRITE)

        # Generic PermissionError
        msg_perm = NierPatch.format_file_error(
            target, "patch", PermissionError(errno.EACCES, "denied")
        )
        self.assertIn("Administrator", msg_perm)

        # Out of disk space
        msg_space = NierPatch.format_file_error(
            target, "write", OSError(errno.ENOSPC, "no space")
        )
        self.assertIn("disk space", msg_space)

    def test_interactive_menu_patch_restore_change_dir_and_exit(self) -> None:
        game_dir = (self.root / "NieRAutomata").resolve()
        game_dir.mkdir()
        dx12 = build_synthetic_pe64(
            game_dir / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )

        out = io.StringIO()
        err = io.StringIO()
        ui = NierPatch.ConsoleUI(stdout=out, stderr=err)
        patcher = NierPatch.NieRPatcher(ui=ui)

        # Actions: 4 (set quoted dir), 1 (patch), 2 (restore), 5 (exit)
        inputs = iter(["4", f'"{game_dir}"', "1", "2", "5"])
        with mock.patch("builtins.input", side_effect=lambda _: next(inputs)):
            rc = NierPatch.run_interactive_menu(
                patcher, initial_directory=self.root, pause_on_exit=False
            )

        self.assertEqual(rc, 0)
        self.assertEqual(err.getvalue(), "")
        output = out.getvalue()
        self.assertIn("Patch applied and verified", output)
        self.assertIn("Restored NieRAutomata.exe", output)
        self.assertEqual(patcher.check_patch_status(dx12, 0x8B6000).status, "unpatched")

    def test_windows_double_click_detection_logic(self) -> None:
        # Non-Windows should always be False
        with mock.patch.object(sys, "platform", "linux"):
            self.assertFalse(NierPatch.is_windows_double_click())

        # Simulated Windows with GetConsoleProcessList
        fake_kernel32 = mock.Mock()
        fake_ctypes = mock.MagicMock()
        fake_ctypes.windll.kernel32 = fake_kernel32

        fake_tty = NarrowEncodingStream(encoding="utf-8", is_tty=True)
        with mock.patch.object(sys, "platform", "win32"):
            with mock.patch.object(sys, "stdin", fake_tty):
                with mock.patch.object(sys, "stdout", fake_tty):
                    with mock.patch.dict(sys.modules, {"ctypes": fake_ctypes}):
                        # Plain script: count=1 -> double-click, count=2 -> terminal
                        with mock.patch.object(NierPatch, "_is_onefile_binary", return_value=False):
                            fake_kernel32.GetConsoleProcessList.return_value = 1
                            self.assertTrue(NierPatch.is_windows_double_click())
                            fake_kernel32.GetConsoleProcessList.return_value = 2
                            self.assertFalse(NierPatch.is_windows_double_click())

                        # Onefile binary: count=2 -> double-click, count=3 -> terminal
                        with mock.patch.object(NierPatch, "_is_onefile_binary", return_value=True):
                            fake_kernel32.GetConsoleProcessList.return_value = 2
                            self.assertTrue(NierPatch.is_windows_double_click())
                            fake_kernel32.GetConsoleProcessList.return_value = 3
                            self.assertFalse(NierPatch.is_windows_double_click())

    def test_backup_path_is_directory_fails_cleanly(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        (self.root / "NieRAutomata.exe.bak").mkdir()
        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))
        self.assertFalse(patcher.patch_all(self.root))
        self.assertIn("is a directory", err.getvalue())

    def test_restore_warns_when_backup_already_patched(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.NEW_BYTES,
        )
        build_synthetic_pe64(
            NierPatch.NieRPatcher.get_backup_path(dx12),
            0x8B6000,
            NierPatch.PatchConfig.NEW_BYTES,
        )
        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))
        self.assertTrue(patcher.restore_all(self.root))
        self.assertIn("already appears to be patched", out.getvalue())

    def test_status_continues_when_one_file_errors(self) -> None:
        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        build_synthetic_pe64(
            self.root / "NieRAutomataCompat.exe",
            0x8AD800,
            NierPatch.PatchConfig.NEW_BYTES,
        )
        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))

        orig_check = patcher.check_patch_status

        def flaky_check(file_path: Path, offset: int):
            if file_path.name == "NieRAutomata.exe":
                raise NierPatch.PatchError("simulated read failure")
            return orig_check(file_path, offset)

        with mock.patch.object(patcher, "check_patch_status", side_effect=flaky_check):
            ok = patcher.show_status(self.root)

        self.assertFalse(ok)
        text = out.getvalue()
        self.assertIn("ERROR", text)
        self.assertIn("simulated read failure", text)
        self.assertIn("NieRAutomataCompat.exe", text)
        self.assertIn("PATCHED", text)

    def test_subprocess_cli_under_cp1252(self) -> None:
        import subprocess

        build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "cp1252"
        script = str(REPO_ROOT / "NierPatch.py")

        for args in (
            ["--status", "-d", str(self.root)],
            ["--dry-run", "-d", str(self.root)],
            ["-d", str(self.root)],
            ["--restore", "-d", str(self.root)],
        ):
            proc = subprocess.run(
                [sys.executable, script, *args],
                env=env,
                capture_output=True,
                text=True,
                encoding="cp1252",
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"CLI failed for {args}: stdout={proc.stdout!r}, stderr={proc.stderr!r}",
            )

    def test_interactive_menu_preserves_autodetected_source_and_skips_pause_on_explicit_exit(self) -> None:
        empty_cwd = (self.root / "empty_cwd").resolve()
        tool_dir = (self.root / "tool_game_dir").resolve()
        empty_cwd.mkdir()
        tool_dir.mkdir()
        build_synthetic_pe64(
            tool_dir / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )

        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))

        prompts_seen = []

        def fake_input(prompt: str) -> str:
            prompts_seen.append(prompt)
            return "5"

        with mock.patch.object(Path, "cwd", return_value=empty_cwd):
            with mock.patch.object(NierPatch, "get_tool_directory", return_value=tool_dir):
                with mock.patch("builtins.input", side_effect=fake_input):
                    rc = NierPatch.run_interactive_menu(
                        patcher, initial_directory=None, pause_on_exit=True
                    )

        self.assertEqual(rc, 0)
        self.assertIn("(tool directory)", out.getvalue())
        self.assertNotIn("(specified directory)", out.getvalue())
        self.assertEqual(len(prompts_seen), 1)
        self.assertNotIn("Press Enter to exit", prompts_seen[0])

    def test_atomic_copy_file_cleans_up_readonly_tmp_on_replace_error(self) -> None:
        src = self.root / "src.bin"
        dst = self.root / "dst.bin"
        src.write_bytes(b"readonly-source-data")
        os.chmod(src, stat.S_IREAD)
        try:
            with mock.patch.object(
                os, "replace", side_effect=PermissionError(errno.EACCES, "locked")
            ):
                with self.assertRaises(NierPatch.PatchError):
                    NierPatch.atomic_copy_file(src, dst)
            self.assertEqual(list(self.root.glob("*.tmp")), [])
        finally:
            os.chmod(src, stat.S_IREAD | stat.S_IWRITE)

    def test_atomic_copy_file_reports_source_read_error_without_temp_file(self) -> None:
        missing_src = self.root / "missing.exe"
        dst = self.root / "missing.exe.bak"
        with self.assertRaises(NierPatch.PatchError) as ctx:
            NierPatch.atomic_copy_file(missing_src, dst)
        msg = str(ctx.exception)
        self.assertIn(f"Failed to read '{missing_src}'", msg)
        self.assertNotIn("Failed to write", msg)
        self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_interactive_menu_does_not_patch_different_dir_when_displayed_dir_only_has_backup(
        self,
    ) -> None:
        cwd_dir = (self.root / "cwd_backup_only").resolve()
        tool_dir = (self.root / "tool_game_dir").resolve()
        cwd_dir.mkdir()
        tool_dir.mkdir()
        build_synthetic_pe64(
            cwd_dir / "NieRAutomata.exe.bak",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        other_exe = build_synthetic_pe64(
            tool_dir / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )

        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))

        inputs = iter(["1", "5"])
        with mock.patch.object(Path, "cwd", return_value=cwd_dir):
            with mock.patch.object(NierPatch, "get_tool_directory", return_value=tool_dir):
                with mock.patch("builtins.input", side_effect=lambda _: next(inputs)):
                    rc = NierPatch.run_interactive_menu(
                        patcher, initial_directory=None, pause_on_exit=False
                    )

        self.assertEqual(rc, 0)
        self.assertEqual(patcher.check_patch_status(other_exe, 0x8B6000).status, "unpatched")
        self.assertIn("No NieR: Automata executables found", err.getvalue())

    def test_interactive_menu_rejects_invalid_target_upfront(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))
        with mock.patch("builtins.input", side_effect=AssertionError("should not prompt")):
            rc = NierPatch.run_interactive_menu(
                patcher, initial_directory=self.root, target_exe="Invalid.exe", pause_on_exit=False
            )
        self.assertEqual(rc, 1)
        self.assertIn("Unsupported executable target", err.getvalue())

    def test_resolve_directory_expands_tilde(self) -> None:
        fake_home = (self.root / "home_dir").resolve()
        game_dir = fake_home / "NieRAutomata"
        game_dir.mkdir(parents=True)
        patcher = NierPatch.NieRPatcher(
            ui=NierPatch.ConsoleUI(stdout=io.StringIO(), stderr=io.StringIO())
        )
        with mock.patch.dict(os.environ, {"HOME": str(fake_home), "USERPROFILE": str(fake_home)}):
            resolved, source, _ = patcher.resolve_directory(Path("~/NieRAutomata"))
        self.assertEqual(resolved, game_dir)
        self.assertEqual(source, "specified directory")

    def test_broken_symlink_backup_reported_consistently(self) -> None:
        dx12 = build_synthetic_pe64(
            self.root / "NieRAutomata.exe",
            0x8B6000,
            NierPatch.PatchConfig.ORIGINAL_BYTES,
        )
        bak = NierPatch.NieRPatcher.get_backup_path(dx12)
        out = io.StringIO()
        err = io.StringIO()
        patcher = NierPatch.NieRPatcher(ui=NierPatch.ConsoleUI(stdout=out, stderr=err))

        created_real_symlink = False
        try:
            bak.symlink_to(self.root / "deleted_target.bak")
            created_real_symlink = True
        except (OSError, NotImplementedError):
            pass

        if created_real_symlink:
            self.assertEqual(patcher._describe_backup(bak), "broken symlink")
            self.assertFalse(patcher.restore_backup(dx12))
            self.assertIn("broken symlink", err.getvalue())
        else:
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with mock.patch.object(Path, "exists", return_value=False):
                    self.assertEqual(patcher._describe_backup(bak), "broken symlink")
                    self.assertFalse(patcher.restore_backup(dx12))
                    self.assertIn("broken symlink", err.getvalue())

    def test_windows_vt100_uses_stderr_handle_for_stderr(self) -> None:
        fake_kernel32 = mock.Mock()
        fake_kernel32.GetStdHandle.return_value = 42
        fake_kernel32.GetConsoleMode.return_value = 1
        fake_kernel32.SetConsoleMode.return_value = 1
        fake_ctypes = mock.MagicMock()
        fake_ctypes.windll.kernel32 = fake_kernel32
        fake_ctypes.c_uint32.return_value = types.SimpleNamespace(value=0)

        with mock.patch.object(sys, "platform", "win32"):
            with mock.patch.dict(sys.modules, {"ctypes": fake_ctypes}):
                self.assertTrue(NierPatch._enable_windows_vt100(sys.stdout))
                self.assertTrue(NierPatch._enable_windows_vt100(sys.stderr))

        handles = [call.args[0] for call in fake_kernel32.GetStdHandle.call_args_list]
        self.assertEqual(handles, [-11, -12])


if __name__ == "__main__":
    unittest.main()
