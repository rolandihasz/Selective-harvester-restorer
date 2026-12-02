#!/usr/bin/env python3

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

MANIFEST_FILENAME = "manifest.json"
HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer

# Bloat directories and extensions to always skip
IGNORE_DIRS = {
    "cache", "caches", "shadercache", "gpucache", "code cache", "dawncache",
    "glcache", "dxcache", "nvcuda", "compute_cache", "crashdumps", "crashes",
    "logs", "log", "temp", "tmp", "telemetry", "blob_storage",
    "service worker", "webstorage", "node_modules", "__pycache__", "htmlcache",
}

IGNORE_EXTS = {
    ".tmp", ".temp", ".log", ".dmp", ".mdmp", ".etl", ".bak", ".old", ".cache",
}

# Executable/script extensions blocked by default so only configs, saves, and media cross over
BINARY_EXTS = {
    ".exe", ".dll", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".com",
}


@dataclass
class ManifestEntry:
    rel_dest: str       # Path inside the harvest archive
    root_kind: str      # "user" | "steam" | "program_data"
    rel_target: str     # Relative path under the target root (POSIX style)
    original_src: str   # Original source path captured at harvest time


def is_windows_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest using a bounded 1 MiB streaming buffer."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(HASH_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def copy_with_sha256(src: Path, dst: Path, expected_sha256: str | None = None) -> tuple[str, int]:
    """
    Stream-copy src -> dst while computing SHA-256, then read-back verify dst on disk.
    Removes dst and raises IOError if read-back or expected hash verification fails.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_digest = hashlib.sha256()
    total_bytes = 0

    with src.open("rb") as f_in, dst.open("wb") as f_out:
        while chunk := f_in.read(HASH_CHUNK_SIZE):
            f_out.write(chunk)
            src_digest.update(chunk)
            total_bytes += len(chunk)

    try:
        shutil.copystat(src, dst)
    except OSError:
        # Preserve byte-verified copy even across filesystems with differing ACL/stat support
        pass

    streamed_hash = src_digest.hexdigest()
    readback_hash = sha256_file(dst)
    target_hash = expected_sha256 or streamed_hash

    if readback_hash != target_hash or streamed_hash != target_hash:
        try:
            dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise IOError(
            f"SHA-256 write verification failed for {dst} "
            f"(expected {target_hash[:16]}..., read back {readback_hash[:16]}...)"
        )

    return readback_hash, total_bytes


def should_ignore(name: str, is_dir: bool, include_binaries: bool = False) -> bool:
    lower = name.lower()
    if is_dir:
        return lower in IGNORE_DIRS or lower.startswith("cache")
    ext = Path(lower).suffix
    if ext in IGNORE_EXTS:
        return True
    if not include_binaries and ext in BINARY_EXTS:
        return True
    return False


def harvest_copy(
    src: Path,
    dst: Path,
    archive_root: Path,
    checksums: dict[str, dict[str, object]],
    stats: dict,
    *,
    include_binaries: bool = False,
) -> None:
    if not src.exists():
        return

    def _process_file(s_file: Path, d_file: Path) -> None:
        if should_ignore(s_file.name, is_dir=False, include_binaries=include_binaries):
            stats["skipped_filter"] += 1
            return
        try:
            file_hash, nbytes = copy_with_sha256(s_file, d_file)
            rel_key = d_file.relative_to(archive_root).as_posix()
            checksums[rel_key] = {"sha256": file_hash, "size": nbytes}
            stats["files"] += 1
            stats["bytes"] += nbytes
        except (PermissionError, OSError) as exc:
            stats["errors"] += 1
            print(f"[WARN] Could not harvest {s_file} -> {d_file}: {exc}", file=sys.stderr)

    if src.is_file():
        _process_file(src, dst)
        return

    for root, dirs, files in os.walk(src):
        dirs[:] = [
            d for d in dirs
            if not should_ignore(d, is_dir=True, include_binaries=include_binaries)
        ]
        rel_root = Path(root).relative_to(src)
        target_root = dst / rel_root
        for fname in files:
            _process_file(Path(root) / fname, target_root / fname)


def restore_copy(
    src: Path,
    dst: Path,
    archive_root: Path,
    checksums: dict[str, dict[str, object]] | None,
    stats: dict,
    *,
    overwrite: bool = False,
    include_binaries: bool = False,
) -> None:
    if not src.exists():
        return

    def _process_file(s_file: Path, d_file: Path) -> None:
        if should_ignore(s_file.name, is_dir=False, include_binaries=include_binaries):
            stats["skipped_filter"] += 1
            return
        if d_file.exists() and not overwrite:
            stats["skipped_exists"] += 1
            return

        expected_hash: str | None = None
        if checksums is not None:
            rel_key = s_file.relative_to(archive_root).as_posix()
            meta = checksums.get(rel_key)
            if not meta or "sha256" not in meta:
                stats["hash_untracked"] += 1
                print(
                    f"[FAIL] UNTRACKED FILE (blocked — not in manifest): {rel_key}",
                    file=sys.stderr,
                )
                return

            expected_hash = str(meta["sha256"]).lower()
            try:
                actual_hash = sha256_file(s_file)
            except (PermissionError, OSError) as exc:
                stats["errors"] += 1
                print(f"[WARN] Could not read {s_file} for hashing: {exc}", file=sys.stderr)
                return

            if actual_hash != expected_hash:
                stats["hash_mismatch"] += 1
                print(
                    f"[FAIL] SHA-256 MISMATCH (blocked): {rel_key}\n"
                    f"       expected: {expected_hash}\n"
                    f"       actual  : {actual_hash}",
                    file=sys.stderr,
                )
                return

        try:
            _, nbytes = copy_with_sha256(s_file, d_file, expected_sha256=expected_hash)
            stats["files"] += 1
            stats["bytes"] += nbytes
            if expected_hash is not None:
                stats["verified"] += 1
        except (PermissionError, OSError) as exc:
            stats["errors"] += 1
            print(f"[WARN] Could not restore {s_file} -> {d_file}: {exc}", file=sys.stderr)

    if src.is_file():
        _process_file(src, dst)
        return

    for root, dirs, files in os.walk(src):
        dirs[:] = [
            d for d in dirs
            if not should_ignore(d, is_dir=True, include_binaries=include_binaries)
        ]
        rel_root = Path(root).relative_to(src)
        target_root = dst / rel_root
        for fname in files:
            _process_file(Path(root) / fname, target_root / fname)


def resolve_roots(user_root: Path, steam_root: Path | None) -> dict[str, Path]:
    drive_root = Path(user_root.anchor) if user_root.anchor else Path("C:/")
    return {
        "user": user_root,
        "steam": steam_root if steam_root else (drive_root / "Program Files (x86)" / "Steam"),
        "program_data": drive_root / "ProgramData",
    }


def resolve_target_path(root_kind: str, rel_target: str, roots: dict[str, Path]) -> Path:
    return roots[root_kind] / Path(*rel_target.split("/"))


# Static catalog: (archive_rel_dest, root_kind, target_rel_path)
STATIC_SPECS: list[tuple[str, str, str]] = [
    # --- Call of Duty (BO6, BO7, MWIII, Warzone players & keybinds) ---
    ("Games/Call_of_Duty/Documents_CoD", "user", "Documents/Call of Duty"),
    ("Games/Call_of_Duty/Local_Activision", "user", "AppData/Local/Activision"),

    # --- General Game Saves (DOOM / id Software, Steam/PC titles, Saved Games) ---
    ("Games/Saved_Games", "user", "Saved Games"),
    ("Games/Documents_My_Games", "user", "Documents/My Games"),
    ("Games/Local_Back4Blood", "user", "AppData/Local/Back4Blood"),

    # --- Steam Userdata (local cloud saves, controller configs, per-account config) ---
    ("Games/Steam/userdata", "steam", "userdata"),
    ("Games/Steam/config", "steam", "config"),

    # --- OBS Studio (profiles, scene collections, basic.ini, global.ini) ---
    ("Streaming_Recording/OBS_Studio", "user", "AppData/Roaming/obs-studio/basic"),
    ("Streaming_Recording/OBS_Global/global.ini", "user", "AppData/Roaming/obs-studio/global.ini"),

    # --- NVIDIA App / Control Panel / DRS Profiles ---
    ("GPU_Benchmarking/NVIDIA_Local", "user", "AppData/Local/NVIDIA"),
    ("GPU_Benchmarking/NVIDIA_Corp_Local", "user", "AppData/Local/NVIDIA Corporation"),
    ("GPU_Benchmarking/NVIDIA_DRS", "program_data", "NVIDIA Corporation/Drs"),

    # --- 3DMark Saved Results & Custom Benchmark Presets ---
    ("GPU_Benchmarking/3DMark_Documents", "user", "Documents/3DMark"),
    ("GPU_Benchmarking/3DMark_Local", "user", "AppData/Local/UL/3DMark"),
    ("GPU_Benchmarking/3DMark_LocalLow", "user", "AppData/LocalLow/UL/3DMark"),

    # --- Screenshots & Captures ---
    ("Media/Screenshots_Pictures", "user", "Pictures/Screenshots"),
    ("Media/Captures_Videos", "user", "Videos/Captures"),

    # --- Antigravity IDE & Gemini CLI / Local State ---
    ("Dev_Tools/Antigravity_Home", "user", ".antigravity"),
    ("Dev_Tools/Antigravity_Roaming", "user", "AppData/Roaming/Antigravity"),
    ("Dev_Tools/Antigravity_Local", "user", "AppData/Local/Antigravity"),
    ("Dev_Tools/Gemini_Home", "user", ".gemini"),
    ("Dev_Tools/Gemini_Roaming", "user", "AppData/Roaming/gemini-cli"),
    ("Dev_Tools/Gemini_Local", "user", "AppData/Local/gemini"),
]

# Legacy archive path aliases for archives created before manifest.json existed
LEGACY_FALLBACK_SPECS: list[tuple[str, str, str]] = [
    ("Games/DOOM_id_Software", "user", "Saved Games/id Software"),
    ("Streaming_Recording/OBS_Global_Config", "user", "AppData/Roaming/obs-studio/global.ini"),
]


def build_harvest_manifest(
    user_root: Path,
    steam_root: Path | None,
    only_filter: str | None = None,
) -> list[ManifestEntry]:
    roots = resolve_roots(user_root, steam_root)
    candidates: list[tuple[str, str, str]] = list(STATIC_SPECS)

    dynamic_bases = [
        ("Home", "", roots["user"]),
        ("AppData_Local", "AppData/Local/", roots["user"] / "AppData" / "Local"),
        ("AppData_Roaming", "AppData/Roaming/", roots["user"] / "AppData" / "Roaming"),
    ]
    for base_label, rel_prefix, base_dir in dynamic_bases:
        if base_dir.exists():
            for entry in base_dir.iterdir():
                low = entry.name.lower()
                if any(k in low for k in ("antigravity", "gemini")):
                    candidates.append((
                        f"Dev_Tools/{base_label}_{entry.name}",
                        "user",
                        f"{rel_prefix}{entry.name}",
                    ))

    seen_src: set[Path] = set()
    entries: list[ManifestEntry] = []
    for rel_dest, root_kind, rel_target in candidates:
        if only_filter and only_filter.lower() not in rel_dest.lower():
            continue
        src_path = resolve_target_path(root_kind, rel_target, roots)
        if src_path not in seen_src and src_path.exists():
            seen_src.add(src_path)
            entries.append(ManifestEntry(
                rel_dest=rel_dest,
                root_kind=root_kind,
                rel_target=rel_target,
                original_src=str(src_path),
            ))
    return entries


def load_restore_manifest(
    archive_dir: Path,
    only_filter: str | None = None,
) -> tuple[list[ManifestEntry], dict[str, dict[str, object]] | None]:
    manifest_file = archive_dir / MANIFEST_FILENAME
    entries: list[ManifestEntry] = []

    if manifest_file.exists():
        raw = json.loads(manifest_file.read_text(encoding="utf-8"))
        for item in raw.get("entries", []):
            entry = ManifestEntry(**item)
            if only_filter and only_filter.lower() not in entry.rel_dest.lower():
                continue
            entries.append(entry)
        raw_checksums = raw.get("checksums")
        checksums = raw_checksums if isinstance(raw_checksums, dict) else None
        return entries, checksums

    print(f"[INFO] No {MANIFEST_FILENAME} found; using built-in path mapping.\n")
    known_map = dict((rel, (rk, rt)) for rel, rk, rt in (STATIC_SPECS + LEGACY_FALLBACK_SPECS))
    for rel_dest, (root_kind, rel_target) in known_map.items():
        if only_filter and only_filter.lower() not in rel_dest.lower():
            continue
        if (archive_dir / Path(*rel_dest.split("/"))).exists():
            entries.append(ManifestEntry(rel_dest, root_kind, rel_target, ""))

    dev_dir = archive_dir / "Dev_Tools"
    if dev_dir.exists():
        prefixes = [
            ("Home_", ""),
            ("AppData_Local_", "AppData/Local/"),
            ("AppData_Roaming_", "AppData/Roaming/"),
        ]
        known_rel = {e.rel_dest for e in entries}
        for child in dev_dir.iterdir():
            rel_dest = f"Dev_Tools/{child.name}"
            if rel_dest in known_rel:
                continue
            if only_filter and only_filter.lower() not in rel_dest.lower():
                continue
            for pfx, rel_prefix in prefixes:
                if child.name.startswith(pfx):
                    folder_name = child.name[len(pfx):]
                    entries.append(ManifestEntry(
                        rel_dest=rel_dest,
                        root_kind="user",
                        rel_target=f"{rel_prefix}{folder_name}",
                        original_src="",
                    ))
                    break
    return entries, None


def run_harvest(args: argparse.Namespace) -> None:
    if not args.dest:
        print("[ERROR] --dest is required when harvesting.", file=sys.stderr)
        sys.exit(2)

    source_root = args.source.resolve()
    if not source_root.exists():
        print(f"[ERROR] Source profile not found: {source_root}", file=sys.stderr)
        sys.exit(1)

    steam_root = args.steam_root.resolve() if args.steam_root else None
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = args.dest.resolve() / f"Profile_Harvest_{stamp}"

    entries = build_harvest_manifest(source_root, steam_root, args.only)
    if not entries:
        print(f"[INFO] No matching target directories found under {source_root}")
        return

    print(f"Mode   : HARVEST{' (DRY RUN)' if args.dry_run else ''}")
    print(f"Source : {source_root}")
    if steam_root:
        print(f"Steam  : {steam_root}")
    print(f"Target : {out_dir}\n")

    checksums: dict[str, dict[str, object]] = {}
    stats = {"files": 0, "skipped_filter": 0, "bytes": 0, "errors": 0}
    for entry in entries:
        src_path = Path(entry.original_src)
        dst_path = out_dir / Path(*entry.rel_dest.split("/"))
        print(f"  [+] {src_path}  -->  {entry.rel_dest}")
        if not args.dry_run:
            harvest_copy(
                src_path,
                dst_path,
                out_dir,
                checksums,
                stats,
                include_binaries=args.include_binaries,
            )

    if not args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)
        manifest_payload = {
            "version": 3,
            "hash_algorithm": "sha256",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "source_user_root": str(source_root),
            "entries": [asdict(e) for e in entries],
            "checksums": dict(sorted(checksums.items())),
        }
        (out_dir / MANIFEST_FILENAME).write_text(
            json.dumps(manifest_payload, indent=2), encoding="utf-8"
        )
        mb = stats["bytes"] / (1024 * 1024)
        print(
            f"\nDone: {stats['files']} files copied & read-back verified ({mb:.2f} MB), "
            f"{len(checksums)} SHA-256 digests recorded, "
            f"{stats['skipped_filter']} bloat/binary files skipped, "
            f"{stats['errors']} errors."
        )
        print(f"Manifest written to: {out_dir / MANIFEST_FILENAME}")
        if stats["errors"] > 0:
            sys.exit(1)


def run_verify(args: argparse.Namespace) -> None:
    archive_dir = args.verify.resolve()
    manifest_file = archive_dir / MANIFEST_FILENAME
    if not manifest_file.is_file():
        print(f"[ERROR] {MANIFEST_FILENAME} not found in {archive_dir}", file=sys.stderr)
        sys.exit(1)

    raw = json.loads(manifest_file.read_text(encoding="utf-8"))
    checksums = raw.get("checksums")
    if not isinstance(checksums, dict):
        print(
            f"[ERROR] {manifest_file} has no 'checksums' table (older v1/v2 archive).",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Mode    : VERIFY (SHA-256)")
    print(f"Archive : {archive_dir}")
    if args.only:
        print(f"Filter  : {args.only}")
    print()

    verified = 0
    missing = 0
    mismatch = 0
    untracked = 0
    read_errors = 0

    for rel_key, meta in sorted(checksums.items()):
        if args.only and args.only.lower() not in rel_key.lower():
            continue
        file_path = archive_dir / Path(*rel_key.split("/"))
        if not file_path.is_file():
            missing += 1
            print(f"  [FAIL] MISSING  : {rel_key}", file=sys.stderr)
            continue
        expected = str(meta.get("sha256", "")).lower()
        try:
            actual = sha256_file(file_path)
        except (PermissionError, OSError) as exc:
            read_errors += 1
            print(f"  [FAIL] READ ERR : {rel_key} ({exc})", file=sys.stderr)
            continue
        if actual != expected:
            mismatch += 1
            print(
                f"  [FAIL] MISMATCH : {rel_key}\n"
                f"         expected : {expected}\n"
                f"         actual   : {actual}",
                file=sys.stderr,
            )
        else:
            verified += 1

    # Detect unexpected/injected files present on disk inside the archive
    for root, _, files in os.walk(archive_dir):
        for fname in files:
            fpath = Path(root) / fname
            rel_key = fpath.relative_to(archive_dir).as_posix()
            if rel_key == MANIFEST_FILENAME:
                continue
            if args.only and args.only.lower() not in rel_key.lower():
                continue
            if rel_key not in checksums:
                untracked += 1
                print(f"  [FAIL] UNTRACKED: {rel_key}", file=sys.stderr)

    print(
        f"Audit result: {verified} OK, {mismatch} mismatched, "
        f"{missing} missing, {untracked} untracked, {read_errors} read errors."
    )
    if any((mismatch, missing, untracked, read_errors)):
        sys.exit(1)


def run_restore(args: argparse.Namespace) -> None:
    archive_dir = args.restore.resolve()
    if not archive_dir.is_dir():
        print(f"[ERROR] Harvest archive folder not found: {archive_dir}", file=sys.stderr)
        sys.exit(1)

    target_user = args.target_user.resolve()
    steam_root = args.steam_root.resolve() if args.steam_root else None
    roots = resolve_roots(target_user, steam_root)

    entries, checksums = load_restore_manifest(archive_dir, args.only)
    if not entries:
        print(f"[INFO] No restorable items matched inside {archive_dir}")
        return

    if not args.skip_verify and checksums is None:
        print(
            "[ERROR] Archive lacks SHA-256 checksums in manifest.json. "
            "Aborting fail-closed restore; re-run with --skip-verify to override.",
            file=sys.stderr,
        )
        sys.exit(1)

    needs_admin = any(e.root_kind == "program_data" for e in entries)
    if needs_admin and not is_windows_admin():
        print(
            "[WARN] Restoring ProgramData (NVIDIA DRS profiles) requires an elevated "
            "Administrator terminal; non-admin runs may see permission warnings for that item.\n"
        )

    verify_label = "DISABLED (--skip-verify)" if args.skip_verify else f"SHA-256 ({len(checksums or {})} hashes)"
    print(f"Mode      : RESTORE{' (DRY RUN)' if args.dry_run else ''}")
    print(f"Archive   : {archive_dir}")
    print(f"Verify    : {verify_label}")
    print(f"User Root : {roots['user']}")
    print(f"Steam     : {roots['steam']}")
    print(f"Overwrite : {'YES' if args.overwrite else 'NO (preserve existing files)'}\n")

    stats = {
        "files": 0,
        "verified": 0,
        "skipped_filter": 0,
        "skipped_exists": 0,
        "hash_mismatch": 0,
        "hash_untracked": 0,
        "bytes": 0,
        "errors": 0,
    }
    active_checksums = None if args.skip_verify else checksums

    for entry in entries:
        src_path = archive_dir / Path(*entry.rel_dest.split("/"))
        if not src_path.exists():
            print(f"  [-] Missing in archive, skipping: {entry.rel_dest}")
            continue
        dst_path = resolve_target_path(entry.root_kind, entry.rel_target, roots)
        status = "EXISTS" if dst_path.exists() else "NEW"
        print(f"  [<-] {entry.rel_dest}  -->  {dst_path}  [{status}]")
        if not args.dry_run:
            restore_copy(
                src_path,
                dst_path,
                archive_dir,
                active_checksums,
                stats,
                overwrite=args.overwrite,
                include_binaries=args.include_binaries,
            )

    if not args.dry_run:
        mb = stats["bytes"] / (1024 * 1024)
        print(
            f"\nDone: {stats['files']} files restored ({mb:.2f} MB, {stats['verified']} SHA-256 verified), "
            f"{stats['skipped_exists']} existing preserved, "
            f"{stats['hash_mismatch']} hash mismatches blocked, "
            f"{stats['hash_untracked']} untracked files blocked, "
            f"{stats['skipped_filter']} bloat/binary skipped, "
            f"{stats['errors']} errors."
        )
        if stats["hash_mismatch"] or stats["hash_untracked"] or stats["errors"]:
            sys.exit(1)


def main() -> None:
    default_user = Path(os.environ.get("USERPROFILE", str(Path.home())))

    parser = argparse.ArgumentParser(
        description="Harvest, SHA-256 verify, and restore Windows game saves, keybinds, OBS, NVIDIA/3DMark, screenshots, and IDE configs."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dest",
        type=Path,
        help="HARVEST mode: destination folder on backup drive (e.g. E:\\Staged).",
    )
    mode_group.add_argument(
        "--verify",
        type=Path,
        metavar="ARCHIVE_DIR",
        help="VERIFY mode: read-only SHA-256 audit of a Profile_Harvest_<timestamp> folder.",
    )
    mode_group.add_argument(
        "--restore",
        type=Path,
        metavar="ARCHIVE_DIR",
        help="RESTORE mode: path to a Profile_Harvest_<timestamp> folder to restore from.",
    )

    parser.add_argument(
        "--source",
        type=Path,
        default=default_user,
        help="HARVEST mode: source Windows user folder (defaults to current %%USERPROFILE%%).",
    )
    parser.add_argument(
        "--target-user",
        type=Path,
        default=default_user,
        help="RESTORE mode: target Windows user folder (defaults to current %%USERPROFILE%%).",
    )
    parser.add_argument(
        "--steam-root",
        type=Path,
        default=None,
        help="Optional custom Steam install path (e.g. D:\\Steam) if not in Program Files (x86).",
    )
    parser.add_argument(
        "--only",
        type=str,
        default=None,
        help="Optional substring filter (e.g. 'Call_of_Duty', 'OBS', 'Steam', 'Dev_Tools').",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="RESTORE mode: overwrite existing destination files (default preserves existing files).",
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="RESTORE mode: bypass SHA-256 verification (for manually edited or legacy v1/v2 archives).",
    )
    parser.add_argument(
        "--include-binaries",
        action="store_true",
        help="Allow executable/DLL/script extensions (.exe, .dll, .ps1, .bat, etc.) during copy.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview all mapped paths without copying or modifying any files.",
    )
    args = parser.parse_args()

    if args.verify:
        run_verify(args)
    elif args.restore:
        run_restore(args)
    elif args.dest:
        run_harvest(args)
    else:
        parser.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()