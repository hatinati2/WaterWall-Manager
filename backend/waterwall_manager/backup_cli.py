"""Create and verify a private backup of WaterWall Manager state only."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import io
import json
import os
import secrets
import sqlite3
import stat
import sys
import tarfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

FORMAT_NAME = "waterwall-manager-state-backup"
FORMAT_VERSION = 1
MAX_ENTRY_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
MAX_ENTRIES = 10_000
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_ENV_BYTES = 1024 * 1024
STATE_LOCKS = (
    ".manager-ca.lock",
    ".manager-server-identity.lock",
    ".manager-domain-identity.lock",
)
SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


class BackupError(RuntimeError):
    """Raised when a Manager backup cannot be created or verified safely."""


def _check_directory(path_value: str | os.PathLike[str], *, owner_uid: int) -> Path:
    path = Path(path_value)
    try:
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise BackupError("Directory path must be absolute and must not traverse symlinks.")
        info = path.stat(follow_symlinks=False)
    except BackupError:
        raise
    except (OSError, RuntimeError):
        raise BackupError("A required private directory is unavailable.") from None
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != owner_uid
        or info.st_mode & 0o077
        or info.st_mode & 0o500 != 0o500
    ):
        raise BackupError("A required directory has unsafe ownership or permissions.")
    return path


def _read_file(
    path: Path,
    *,
    owner_uid: int,
    allow_group_read: bool = False,
    max_bytes: int = MAX_ENTRY_BYTES,
    expected_stat: os.stat_result | None = None,
) -> tuple[bytes, os.stat_result]:
    try:
        if path.resolve(strict=True) != path:
            raise BackupError("Backup source files must not be symlinks.")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except BackupError:
        raise
    except (OSError, RuntimeError):
        raise BackupError("A required backup source file is unavailable.") from None

    try:
        info = os.fstat(descriptor)
        unsafe_permissions = (
            info.st_mode & 0o037 != 0
            if allow_group_read
            else info.st_mode & 0o077 != 0
        )
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != owner_uid
            or info.st_nlink != 1
            or unsafe_permissions
            or info.st_mode & 0o600 != 0o600
            or info.st_size < 0
            or info.st_size > max_bytes
        ):
            raise BackupError("A backup source file has unsafe ownership or permissions, or size.")
        if expected_stat is not None and (
            info.st_dev,
            info.st_ino,
            info.st_size,
            stat.S_IMODE(info.st_mode),
        ) != (
            expected_stat.st_dev,
            expected_stat.st_ino,
            expected_stat.st_size,
            stat.S_IMODE(expected_stat.st_mode),
        ):
            raise BackupError("A backup source changed while it was being read.")

        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) != info.st_size or len(data) > max_bytes:
            raise BackupError("A backup source changed size while it was being read.")
        return data, info
    finally:
        os.close(descriptor)


def _sqlite_snapshot(path: Path, *, owner_uid: int, expected_stat: os.stat_result) -> bytes:
    """Use SQLite's online backup API so committed WAL data is included."""
    source = None
    destination = None
    try:
        before = path.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != owner_uid
            or before.st_nlink != 1
            or before.st_mode & 0o077
            or (before.st_dev, before.st_ino) != (expected_stat.st_dev, expected_stat.st_ino)
        ):
            raise BackupError("A Manager database has unsafe or changing file metadata.")
        source = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=5.0)
        destination = sqlite3.connect(":memory:")
        source.backup(destination)
        data = destination.serialize()
        after = path.stat(follow_symlinks=False)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise BackupError("A Manager database changed while it was being backed up.")
        if len(data) > MAX_ENTRY_BYTES:
            raise BackupError("A Manager database exceeds the backup size limit.")
        return data
    except BackupError:
        raise
    except (OSError, sqlite3.Error, ValueError):
        raise BackupError("A Manager SQLite database could not be snapshotted safely.") from None
    finally:
        if destination is not None:
            destination.close()
        if source is not None:
            source.close()


@contextmanager
def _lock_identity_stores(state_directory: Path, *, owner_uid: int) -> Iterator[None]:
    """Coordinate with atomic CA and certificate provisioning routines."""
    descriptors: list[int] = []
    try:
        for name in STATE_LOCKS:
            path = state_directory / name
            try:
                descriptor = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
            except FileNotFoundError:
                continue
            except OSError:
                raise BackupError("A Manager identity lock file is unavailable.") from None
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != owner_uid
                or info.st_nlink != 1
                or info.st_mode & 0o077
            ):
                os.close(descriptor)
                raise BackupError("A Manager identity lock file has unsafe metadata.")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
            except OSError:
                os.close(descriptor)
                raise BackupError("A Manager identity store is busy or unavailable.") from None
            descriptors.append(descriptor)
        yield
    finally:
        for descriptor in reversed(descriptors):
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)


def _snapshot_state(
    state_directory: Path, *, owner_uid: int
) -> tuple[list[dict[str, Any]], dict[str, bytes]]:
    records: list[dict[str, Any]] = [
        {"path": "state", "type": "directory", "mode": 0o700, "size": 0}
    ]
    payloads: dict[str, bytes] = {}
    total_bytes = 0

    def visit(directory: Path, relative: PurePosixPath) -> None:
        nonlocal total_bytes
        try:
            children = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError:
            raise BackupError("Manager state could not be enumerated safely.") from None
        for child in children:
            name = child.name
            if name in STATE_LOCKS and relative == PurePosixPath("."):
                continue
            if name.endswith(SQLITE_SIDECARS):
                continue
            try:
                info = child.stat(follow_symlinks=False)
            except OSError:
                raise BackupError("A Manager state entry changed during backup.") from None
            member_path = relative / name
            archive_path = (
                f"state/{member_path.as_posix()}"
                if str(relative) != "."
                else f"state/{name}"
            )
            if len(archive_path) > 1024:
                raise BackupError("A Manager state path exceeds the supported length.")

            if stat.S_ISDIR(info.st_mode):
                if (
                    info.st_uid != owner_uid
                    or info.st_mode & 0o077
                    or info.st_mode & 0o500 != 0o500
                ):
                    raise BackupError("A Manager state directory has unsafe ownership or permissions.")
                if ".tmp-" in name:
                    raise BackupError("A Manager identity operation is in progress; retry later.")
                records.append(
                    {
                        "path": archive_path,
                        "type": "directory",
                        "mode": stat.S_IMODE(info.st_mode),
                        "size": 0,
                    }
                )
                visit(Path(child.path), member_path)
                continue

            if not stat.S_ISREG(info.st_mode):
                raise BackupError("Manager state contains a symlink or unsupported file type.")
            if info.st_uid != owner_uid or info.st_nlink != 1 or info.st_mode & 0o077:
                raise BackupError("A Manager state file has unsafe ownership or permissions.")

            source_path = Path(child.path)
            if source_path.name.endswith(".sqlite3"):
                data = _sqlite_snapshot(
                    source_path,
                    owner_uid=owner_uid,
                    expected_stat=info,
                )
            else:
                data, _ = _read_file(
                    source_path,
                    owner_uid=owner_uid,
                    expected_stat=info,
                )
            total_bytes += len(data)
            if total_bytes > MAX_TOTAL_BYTES:
                raise BackupError("Manager state exceeds the total backup size limit.")
            records.append(
                {
                    "path": archive_path,
                    "type": "file",
                    "mode": stat.S_IMODE(info.st_mode),
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
            payloads[archive_path] = data
            if len(records) > MAX_ENTRIES:
                raise BackupError("Manager state contains too many entries.")

    visit(state_directory, PurePosixPath("."))
    records.sort(key=lambda item: item["path"])
    return records, payloads


def _add_member(
    archive: tarfile.TarFile,
    *,
    name: str,
    member_type: bytes,
    mode: int,
    mtime: int,
    data: bytes = b"",
) -> None:
    info = tarfile.TarInfo(name)
    info.type = member_type
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = mtime
    info.size = len(data) if member_type == tarfile.REGTYPE else 0
    archive.addfile(
        info,
        io.BytesIO(data) if member_type == tarfile.REGTYPE else None,
    )


def _is_within(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
        return True
    except ValueError:
        return False


def create_backup(
    *,
    state_dir: str | os.PathLike[str],
    env_file: str | os.PathLike[str],
    output: str | os.PathLike[str],
) -> dict[str, Any]:
    """Create one immutable mode-0600 archive of Manager state and manager.env."""
    root_uid = os.geteuid()
    state_value = Path(state_dir)
    env_path = Path(env_file)
    output_path = Path(output)

    if not output_path.is_absolute() or output_path.name in {"", ".", ".."}:
        raise BackupError("The backup output path must be an absolute file path.")
    if not env_path.is_absolute() or not state_value.is_absolute():
        raise BackupError("Manager source paths must be absolute.")

    try:
        state_owner = state_value.stat(follow_symlinks=False).st_uid
    except OSError:
        raise BackupError("Manager state directory is unavailable.") from None
    state_directory = _check_directory(state_value, owner_uid=state_owner)
    env_data, env_info = _read_file(
        env_path,
        owner_uid=root_uid,
        allow_group_read=True,
        max_bytes=MAX_ENV_BYTES,
    )
    if env_info.st_mode & 0o037 or env_info.st_mode & 0o600 != 0o600:
        raise BackupError("The Manager environment file has unsafe permissions.")

    output_parent = output_path.parent
    if output_parent.resolve(strict=True) != output_parent:
        raise BackupError("The backup output directory must not traverse symlinks.")
    _check_directory(output_parent, owner_uid=root_uid)
    env_parent = env_path.parent.resolve(strict=True)
    if _is_within(output_path, state_directory) or _is_within(output_path, env_parent):
        raise BackupError("The backup archive must be stored outside Manager state and settings directories.")
    if output_path.exists() or os.path.lexists(output_path):
        raise BackupError("The backup output file already exists; backups are never overwritten.")
    if not output_path.name.endswith(".tar.gz"):
        raise BackupError("The backup output filename must end in .tar.gz.")

    with _lock_identity_stores(state_directory, owner_uid=state_owner):
        records, payloads = _snapshot_state(state_directory, owner_uid=state_owner)

    records.append(
        {
            "path": "manager.env",
            "type": "file",
            "mode": stat.S_IMODE(env_info.st_mode),
            "size": len(env_data),
            "sha256": hashlib.sha256(env_data).hexdigest(),
        }
    )
    records.sort(key=lambda item: item["path"])
    created_at = datetime.now(UTC).isoformat(timespec="seconds")
    manifest = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "created_at": created_at,
        "state_owner_uid": state_owner,
        "entries": records,
    }
    manifest_data = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(manifest_data) > MAX_MANIFEST_BYTES:
        raise BackupError("The backup manifest exceeds the supported size.")

    temporary_path = output_parent / f".wwm-backup-{secrets.token_hex(16)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            temporary_path,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(descriptor, "w+b") as stream:
            descriptor = -1
            now = int(datetime.now(UTC).timestamp())
            with tarfile.open(fileobj=stream, mode="w:gz", compresslevel=6) as archive:
                _add_member(
                    archive,
                    name="manifest.json",
                    member_type=tarfile.REGTYPE,
                    mode=0o600,
                    data=manifest_data,
                    mtime=now,
                )
                for item in records:
                    name = item["path"]
                    if item["type"] == "directory":
                        _add_member(
                            archive,
                            name=f"{name.rstrip('/')}/",
                            member_type=tarfile.DIRTYPE,
                            mode=item["mode"],
                            mtime=now,
                        )
                    else:
                        data = env_data if name == "manager.env" else payloads[name]
                        _add_member(
                            archive,
                            name=name,
                            member_type=tarfile.REGTYPE,
                            mode=item["mode"],
                            data=data,
                            mtime=now,
                        )
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(0)
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            archive_sha256 = digest.hexdigest()
            archive_size = os.fstat(stream.fileno()).st_size

        os.link(temporary_path, output_path, follow_symlinks=False)
        os.unlink(temporary_path)
        directory_fd = os.open(output_parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BackupError:
        raise
    except (OSError, tarfile.TarError):
        raise BackupError("The Manager backup archive could not be written safely.") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass

    return {
        "status": "created",
        "archive": str(output_path),
        "archive_size": archive_size,
        "archive_sha256": archive_sha256,
        "entry_count": len(records),
        "created_at": created_at,
        "contains_waterwall_configuration": False,
    }


def _safe_member_path(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or chr(92) in value
        or chr(0) in value
    ):
        raise BackupError("The archive contains an unsafe path.")
    if "//" in value or value.endswith("//"):
        raise BackupError("The archive contains a non-canonical path.")
    normalized = value.removesuffix("/")
    path = PurePosixPath(normalized)
    if (
        not normalized
        or path.is_absolute()
        or any(part in {"", ".", ".."} for part in path.parts)
        or len(normalized) > 1024
        or (
            normalized not in {"manager.env", "state"}
            and not normalized.startswith("state/")
        )
    ):
        raise BackupError("The archive contains an unsafe path.")
    return normalized


def verify_backup(archive_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify archive structure, paths, metadata and every file digest."""
    path = Path(archive_path)
    try:
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise BackupError("The archive path must be absolute and must not be a symlink.")
        info = path.stat(follow_symlinks=False)
    except BackupError:
        raise
    except (OSError, RuntimeError):
        raise BackupError("The backup archive is unavailable.") from None
    try:
        parent_info = path.parent.stat(follow_symlinks=False)
    except OSError:
        raise BackupError("The backup archive directory is unavailable.") from None
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & 0o077
        or info.st_uid != os.geteuid()
        or not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_mode & 0o077
        or info.st_size <= 0
        or info.st_size > MAX_ARCHIVE_BYTES
    ):
        raise BackupError("The backup archive has unsafe ownership, permissions or size.")

    with path.open("rb") as stream:
        archive_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    try:
        with tarfile.open(path, mode="r:gz") as archive:
            members = archive.getmembers()
            if not members or len(members) > MAX_ENTRIES + 2:
                raise BackupError("The backup archive has an invalid number of entries.")
            if members[0].name != "manifest.json" or not members[0].isreg():
                raise BackupError("The backup manifest is missing or is not the first regular file.")
            manifest_member = members[0]
            if manifest_member.size > MAX_MANIFEST_BYTES:
                raise BackupError("The backup manifest exceeds the supported size.")
            manifest_stream = archive.extractfile(manifest_member)
            if manifest_stream is None:
                raise BackupError("The backup manifest cannot be read.")
            manifest_data = manifest_stream.read(MAX_MANIFEST_BYTES + 1)
            if len(manifest_data) != manifest_member.size or len(manifest_data) > MAX_MANIFEST_BYTES:
                raise BackupError("The backup manifest is truncated or oversized.")
            manifest = json.loads(manifest_data)
            if (
                not isinstance(manifest, dict)
                or manifest.get("format") != FORMAT_NAME
                or manifest.get("version") != FORMAT_VERSION
                or not isinstance(manifest.get("created_at"), str)
                or not isinstance(manifest.get("entries"), list)
            ):
                raise BackupError("The backup manifest format is unsupported.")

            if len(manifest["entries"]) > MAX_ENTRIES + 1:
                raise BackupError("The backup manifest contains too many entries.")
            expected: dict[str, dict[str, Any]] = {}
            for record in manifest["entries"]:
                if not isinstance(record, dict):
                    raise BackupError("The backup manifest contains an invalid entry.")
                member_path = _safe_member_path(record.get("path"))
                if member_path in expected:
                    raise BackupError("The backup manifest contains duplicate paths.")
                if record.get("type") not in {"file", "directory"}:
                    raise BackupError("The backup manifest contains an invalid entry type.")
                mode = record.get("mode")
                size = record.get("size")
                if (
                    isinstance(mode, bool)
                    or not isinstance(mode, int)
                    or mode < 0
                    or mode > 0o777
                    or isinstance(size, bool)
                    or not isinstance(size, int)
                    or size < 0
                ):
                    raise BackupError("The backup manifest contains invalid metadata.")
                if record["type"] == "file":
                    if member_path == "manager.env":
                        if mode & 0o037 or mode & 0o600 != 0o600:
                            raise BackupError("The archived Manager environment has unsafe permissions.")
                    elif mode & 0o077 or mode & 0o600 != 0o600:
                        raise BackupError("An archived Manager state file has unsafe permissions.")
                    digest = record.get("sha256")
                    if (
                        not isinstance(digest, str)
                        or len(digest) != 64
                        or any(char not in "0123456789abcdef" for char in digest)
                        or size > MAX_ENTRY_BYTES
                    ):
                        raise BackupError("The backup manifest contains an invalid file digest.")
                elif size != 0:
                    raise BackupError("A backup directory entry has a nonzero size.")
                elif mode & 0o077 or mode & 0o500 != 0o500:
                    raise BackupError("An archived Manager directory has unsafe permissions.")
                expected[member_path] = record

            if "manager.env" not in expected or "state" not in expected:
                raise BackupError("The archive does not contain both Manager settings and state.")

            seen: set[str] = set()
            total_bytes = 0
            for member in members[1:]:
                member_path = _safe_member_path(member.name)
                if member_path in seen or member_path not in expected:
                    raise BackupError("The archive contains a duplicate or undeclared entry.")
                seen.add(member_path)
                record = expected[member_path]
                if (member.mode & 0o777) != record["mode"]:
                    raise BackupError("An archive entry's permissions do not match its manifest.")
                if record["type"] == "directory":
                    if not member.isdir() or member.size != 0:
                        raise BackupError("An archive directory entry has an invalid type.")
                    continue
                if not member.isreg() or member.size != record["size"]:
                    raise BackupError("An archive file entry has an invalid type or size.")
                total_bytes += member.size
                if total_bytes > MAX_TOTAL_BYTES:
                    raise BackupError("The archive exceeds the supported expanded size.")
                stream = archive.extractfile(member)
                if stream is None:
                    raise BackupError("An archive file entry cannot be read.")
                digest = hashlib.sha256()
                remaining = member.size
                while remaining:
                    chunk = stream.read(min(64 * 1024, remaining))
                    if not chunk:
                        raise BackupError("An archive file entry is truncated.")
                    digest.update(chunk)
                    remaining -= len(chunk)
                if digest.hexdigest() != record["sha256"]:
                    raise BackupError("An archive file does not match its manifest digest.")

            if seen != set(expected):
                raise BackupError("The archive is missing one or more declared entries.")
            if expected["manager.env"]["type"] != "file" or expected["state"]["type"] != "directory":
                raise BackupError("The Manager environment or state entry has an invalid type.")
    except BackupError:
        raise
    except (OSError, tarfile.TarError, json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError):
        raise BackupError("The backup archive is malformed or cannot be verified.") from None

    return {
        "status": "verified",
        "archive": str(path),
        "archive_size": info.st_size,
        "archive_sha256": archive_digest,
        "entry_count": len(expected),
        "created_at": manifest["created_at"],
        "contains_waterwall_configuration": False,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waterwall-manager-backup",
        description="Create or verify a backup of WaterWall Manager's own state only.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    create = subparsers.add_parser("create", help="create a private Manager state archive")
    create.add_argument("--output", required=True, help="absolute output path ending in .tar.gz")
    create.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR", "/var/lib/waterwall-manager"),
    )
    create.add_argument(
        "--env-file",
        default="/etc/waterwall-manager/manager.env",
        help="root-owned Manager environment file",
    )
    verify = subparsers.add_parser("verify", help="verify a previously created archive")
    verify.add_argument("archive", help="absolute path to the archive")

    restore = subparsers.add_parser(
        "restore",
        help="restore Manager state while waterwall-manager.service is already stopped",
    )
    restore.add_argument("archive", help="verified source backup archive")
    restore.add_argument("--rollback-output", required=True, help="new pre-restore rollback archive")
    restore.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR", "/var/lib/waterwall-manager"),
    )
    restore.add_argument("--env-file", default="/etc/waterwall-manager/manager.env")
    restore.add_argument("--confirm-restore", action="store_true")

    recover = subparsers.add_parser(
        "recover",
        help="recover or clean up an interrupted Manager state restore",
    )
    recover.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR", "/var/lib/waterwall-manager"),
    )
    recover.add_argument("--env-file", default="/etc/waterwall-manager/manager.env")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("WaterWall Manager backup commands must be run as root.", file=sys.stderr)
        return 2
    try:
        if args.command == "create":
            result = create_backup(
                state_dir=args.state_dir,
                env_file=args.env_file,
                output=args.output,
            )
        elif args.command == "verify":
            result = verify_backup(args.archive)
        elif args.command == "restore":
            from waterwall_manager.backup_restore import restore_backup

            result = restore_backup(
                archive=args.archive,
                rollback_output=args.rollback_output,
                state_dir=args.state_dir,
                env_file=args.env_file,
                confirm_restore=args.confirm_restore,
            )
        else:
            from waterwall_manager.backup_restore import recover_restore

            result = recover_restore(
                state_dir=args.state_dir,
                env_file=args.env_file,
            )
    except BackupError as exc:
        print(f"WaterWall Manager backup failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
