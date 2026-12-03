"""Unprivileged Manager-only backup operations used by the authenticated panel API."""

from __future__ import annotations

import os
import re
import secrets
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from waterwall_manager.backup_cli import BackupError, create_backup, verify_backup

BACKUP_DIRECTORY_ENV = "WATERWALL_MANAGER_BACKUP_DIR"
ENV_FILE_ENV = "WATERWALL_MANAGER_ENV_FILE"
ENV_OWNER_UID_ENV = "WATERWALL_MANAGER_BACKUP_ENV_OWNER_UID"
DEFAULT_BACKUP_DIRECTORY = "/var/lib/waterwall-manager-backups"
DEFAULT_ENV_FILE = "/etc/waterwall-manager/manager.env"
MAX_BACKUPS = 50
BACKUP_ID_PATTERN = re.compile(r"^manager-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\.tar\.gz$")


class BackupNotFound(BackupError):
    """Raised when an archive identifier is not present in the private backup store."""


class BackupStoreFull(BackupError):
    """Raised when the private store reaches its fixed retention ceiling."""


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _backup_context(state_dir: str | os.PathLike[str]) -> tuple[Path, Path, int]:
    """Resolve and validate private, non-overlapping Manager paths."""
    process_uid = os.geteuid()
    state_path = Path(state_dir)
    env_path = Path(os.environ.get(ENV_FILE_ENV, DEFAULT_ENV_FILE))
    backup_path = Path(os.environ.get(BACKUP_DIRECTORY_ENV, DEFAULT_BACKUP_DIRECTORY))

    if not state_path.is_absolute() or state_path.resolve(strict=True) != state_path:
        raise BackupError("Manager state directory is unavailable.")
    if not env_path.is_absolute() or not backup_path.is_absolute():
        raise BackupError("Manager backup paths must be absolute.")

    try:
        env_owner_uid = int(os.environ.get(ENV_OWNER_UID_ENV, "0"), 10)
    except ValueError:
        raise BackupError("Manager environment ownership is not configured safely.") from None
    if env_owner_uid < 0:
        raise BackupError("Manager environment ownership is not configured safely.")

    try:
        env_parent = env_path.parent
        if env_parent.resolve(strict=True) != env_parent:
            raise BackupError("Manager settings directory must not traverse symlinks.")
        env_parent_info = env_parent.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(env_parent_info.st_mode)
            or env_parent_info.st_uid != env_owner_uid
            or env_parent_info.st_mode & 0o027
            or env_parent_info.st_mode & 0o700 != 0o700
        ):
            raise BackupError("Manager settings directory has unsafe ownership or permissions.")

        if backup_path.resolve(strict=True) != backup_path:
            raise BackupError("Manager backup directory must not traverse symlinks.")
        backup_info = backup_path.stat(follow_symlinks=False)
    except BackupError:
        raise
    except (OSError, RuntimeError):
        raise BackupError("Manager backup storage is unavailable.") from None

    if (
        not stat.S_ISDIR(backup_info.st_mode)
        or backup_info.st_uid != process_uid
        or backup_info.st_mode & 0o077
        or backup_info.st_mode & 0o700 != 0o700
    ):
        raise BackupError(
            "Manager backup storage must be owned by the service account and mode 0700."
        )

    state_resolved = state_path.resolve(strict=True)
    env_parent_resolved = env_parent.resolve(strict=True)
    backup_resolved = backup_path.resolve(strict=True)
    if (
        _is_within(backup_resolved, state_resolved)
        or _is_within(state_resolved, backup_resolved)
        or _is_within(backup_resolved, env_parent_resolved)
        or _is_within(env_parent_resolved, backup_resolved)
    ):
        raise BackupError(
            "Manager backup storage must be separate from state and settings directories."
        )

    return backup_path, env_path, env_owner_uid


def _archive_path(
    backup_directory: Path,
    backup_id: str,
    *,
    require_existing: bool = True,
) -> Path:
    if not BACKUP_ID_PATTERN.fullmatch(backup_id):
        raise BackupNotFound("Backup was not found.")
    path = backup_directory / backup_id
    if require_existing and not os.path.lexists(path):
        raise BackupNotFound("Backup was not found.")
    return path


def _archive_is_private(path: Path, *, owner_uid: int) -> tuple[bool, os.stat_result | None]:
    try:
        info = path.stat(follow_symlinks=False)
    except OSError:
        return False, None
    safe = (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == owner_uid
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_size > 0
    )
    return safe, info


def list_manager_backups(*, state_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """List metadata only; this deliberately does not claim archives are verified."""
    backup_directory, _, _ = _backup_context(state_dir)
    process_uid = os.geteuid()
    candidates = [
        item for item in backup_directory.iterdir()
        if BACKUP_ID_PATTERN.fullmatch(item.name)
    ]
    candidates.sort(
        key=lambda item: item.stat(follow_symlinks=False).st_mtime
        if not item.is_symlink() else 0,
        reverse=True,
    )
    items: list[dict[str, Any]] = []
    for item in candidates[:MAX_BACKUPS]:
        safe, info = _archive_is_private(item, owner_uid=process_uid)
        if info is None:
            continue
        items.append(
            {
                "id": item.name,
                "status": "not_verified" if safe else "unsafe",
                "size_bytes": info.st_size,
                "modified_at": datetime.fromtimestamp(info.st_mtime, UTC).isoformat(
                    timespec="seconds"
                ),
            }
        )
    return {"items": items, "total": len(candidates), "max_backups": MAX_BACKUPS}


def create_manager_backup(*, state_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Create one private archive without changing Manager or WaterWall runtime state."""
    backup_directory, env_file, env_owner_uid = _backup_context(state_dir)
    existing = sum(
        1 for item in backup_directory.iterdir()
        if BACKUP_ID_PATTERN.fullmatch(item.name)
    )
    if existing >= MAX_BACKUPS:
        raise BackupStoreFull(
            "The backup store is full. Use the documented root-only CLI workflow "
            "to archive or remove old backups."
        )

    created_at = datetime.now(UTC)
    backup_id = (
        f"manager-{created_at.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(6)}.tar.gz"
    )
    archive = _archive_path(backup_directory, backup_id, require_existing=False)
    result = create_backup(
        state_dir=state_dir,
        env_file=env_file,
        output=archive,
        env_owner_uid=env_owner_uid,
    )
    safe, info = _archive_is_private(archive, owner_uid=os.geteuid())
    if not safe or info is None:
        raise BackupError(
            "The created archive does not have the required private ownership and permissions."
        )

    return {
        "id": backup_id,
        "status": "created",
        "created_at": result["created_at"],
        "size_bytes": info.st_size,
        "archive_sha256": result["archive_sha256"],
        "entry_count": result["entry_count"],
        "contains_waterwall_configuration": False,
    }


def verify_manager_backup(
    *,
    state_dir: str | os.PathLike[str],
    backup_id: str,
) -> dict[str, Any]:
    """Fully verify one archive selected by a constrained filename, never by a path."""
    backup_directory, _, _ = _backup_context(state_dir)
    archive = _archive_path(backup_directory, backup_id)
    safe, info = _archive_is_private(archive, owner_uid=os.geteuid())
    if not safe or info is None:
        raise BackupError("The archive has unsafe ownership, permissions or file type.")

    try:
        result = verify_backup(archive)
    except BackupError:
        raise BackupError("The archive failed integrity verification.") from None

    return {
        "id": backup_id,
        "status": "verified",
        "created_at": result["created_at"],
        "size_bytes": info.st_size,
        "archive_sha256": result["archive_sha256"],
        "entry_count": result["entry_count"],
        "contains_waterwall_configuration": False,
    }
