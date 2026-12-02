"""Crash-recoverable restore for WaterWall Manager's own state."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import secrets
from pathlib import Path, PurePosixPath
from typing import Any

from waterwall_manager.backup_cli import (
    MAX_MANIFEST_BYTES,
    BackupError,
    _read_file,
    _safe_member_path,
    create_backup,
    verify_backup,
)

SERVICE_NAME = "waterwall-manager.service"
_TOKEN_PATTERN = re.compile(r"^[0-9a-f]{32}$")
_PHASES = {
    "staging",
    "state_old_moved",
    "state_new_installed",
    "env_old_moved",
    "env_new_installed",
    "committed",
}
MAX_JOURNAL_BYTES = 128 * 1024


def _journal_path(state_dir: Path) -> Path:
    return state_dir.parent / f".{state_dir.name}.restore-journal.json"


def _sync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _require_service_stopped() -> None:
    """Fail closed unless systemd reports the installed Manager service inactive."""
    try:
        result = subprocess.run(
            [
                "systemctl",
                "show",
                SERVICE_NAME,
                "--property=LoadState",
                "--property=ActiveState",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise BackupError("Cannot confirm that the Manager service is stopped.") from None
    if result.returncode != 0:
        raise BackupError("Cannot confirm that the Manager service is stopped.")
    properties: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            properties[key] = value
    if properties.get("LoadState") != "loaded" or properties.get("ActiveState") not in {
        "inactive",
        "failed",
    }:
        raise BackupError(
            "Stop waterwall-manager.service manually before restore; this command never stops services."
        )


def _check_destination(
    state_dir: Path, env_file: Path
) -> tuple[os.stat_result, os.stat_result]:
    if not state_dir.is_absolute() or not env_file.is_absolute():
        raise BackupError("Manager restore target paths must be absolute.")
    try:
        state_info = state_dir.stat(follow_symlinks=False)
        env_info = env_file.stat(follow_symlinks=False)
        state_parent = state_dir.parent.stat(follow_symlinks=False)
        env_parent = env_file.parent.stat(follow_symlinks=False)
    except OSError:
        raise BackupError("The installed Manager state or settings file is unavailable.") from None
    if (
        not stat.S_ISDIR(state_info.st_mode)
        or state_info.st_uid == 0
        or state_info.st_mode & 0o077
        or state_info.st_nlink != 1
        or not stat.S_ISDIR(state_parent.st_mode)
        or state_parent.st_uid != 0
        or state_parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise BackupError("The installed Manager state directory has unsafe metadata.")
    if (
        not stat.S_ISREG(env_info.st_mode)
        or env_info.st_uid != 0
        or env_info.st_nlink != 1
        or env_info.st_mode & 0o037
        or env_info.st_mode & 0o600 != 0o600
        or not stat.S_ISDIR(env_parent.st_mode)
        or env_parent.st_uid != 0
        or env_parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise BackupError("The installed Manager environment file has unsafe metadata.")
    return state_info, env_info


def _remove_path(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
        shutil.rmtree(path)
    else:
        path.unlink()


def _write_journal(path: Path, data: dict[str, Any]) -> None:
    raw = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(raw) > MAX_JOURNAL_BYTES:
        raise BackupError("Restore transaction journal exceeds the supported size.")
    temporary = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        _sync_directory(path.parent)
    except OSError:
        raise BackupError("Restore transaction journal could not be written safely.") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _read_journal(path: Path) -> dict[str, Any]:
    raw, info = _read_file(
        path,
        owner_uid=0,
        max_bytes=MAX_JOURNAL_BYTES,
    )
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise BackupError("Restore transaction journal has unsafe permissions.")
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise BackupError("Restore transaction journal is malformed.") from None
    if not isinstance(data, dict):
        raise BackupError("Restore transaction journal is malformed.")
    return data


def _transaction_paths(
    state_dir: Path, env_file: Path, journal: dict[str, Any]
) -> dict[str, Path]:
    token = journal.get("token")
    if not isinstance(token, str) or not _TOKEN_PATTERN.fullmatch(token):
        raise BackupError("Restore transaction journal contains an invalid token.")
    expected = {
        "state_dir": str(state_dir),
        "env_file": str(env_file),
        "stage_state": str(state_dir.parent / f".{state_dir.name}.restore-stage-{token}"),
        "old_state": str(state_dir.parent / f".{state_dir.name}.restore-old-{token}"),
        "stage_env": str(env_file.parent / f".{env_file.name}.restore-stage-{token}"),
        "old_env": str(env_file.parent / f".{env_file.name}.restore-old-{token}"),
    }
    for key, value in expected.items():
        if journal.get(key) != value:
            raise BackupError("Restore transaction journal contains an unexpected path.")
    if journal.get("phase") not in _PHASES:
        raise BackupError("Restore transaction journal contains an invalid phase.")
    return {key: Path(value) for key, value in expected.items()}


def _recover_paths(state_dir: Path, env_file: Path, paths: dict[str, Path], phase: str) -> None:
    if phase == "committed":
        try:
            state_info = state_dir.lstat()
            env_info = env_file.lstat()
        except OSError:
            raise BackupError("Committed restore is missing an installed target; manual recovery is required.") from None
        if not stat.S_ISDIR(state_info.st_mode) or stat.S_ISLNK(state_info.st_mode):
            raise BackupError("Committed state target is not a real directory; manual recovery is required.")
        if not stat.S_ISREG(env_info.st_mode) or stat.S_ISLNK(env_info.st_mode):
            raise BackupError("Committed settings target is not a regular file; manual recovery is required.")
        _remove_path(paths["old_state"])
        _remove_path(paths["old_env"])
    else:
        if os.path.lexists(paths["old_state"]):
            old_info = paths["old_state"].lstat()
            if not stat.S_ISDIR(old_info.st_mode) or stat.S_ISLNK(old_info.st_mode):
                raise BackupError("Previous Manager state path is unsafe; manual recovery is required.")
            _remove_path(state_dir)
            os.replace(paths["old_state"], state_dir)
        else:
            try:
                current_info = state_dir.lstat()
            except OSError:
                raise BackupError("Previous Manager state is missing; manual recovery is required.") from None
            if not stat.S_ISDIR(current_info.st_mode) or stat.S_ISLNK(current_info.st_mode):
                raise BackupError("Previous Manager state is missing; manual recovery is required.")

        if os.path.lexists(paths["old_env"]):
            old_info = paths["old_env"].lstat()
            if not stat.S_ISREG(old_info.st_mode) or stat.S_ISLNK(old_info.st_mode):
                raise BackupError("Previous Manager settings path is unsafe; manual recovery is required.")
            _remove_path(env_file)
            os.replace(paths["old_env"], env_file)
        else:
            try:
                current_info = env_file.lstat()
            except OSError:
                raise BackupError("Previous Manager settings are missing; manual recovery is required.") from None
            if not stat.S_ISREG(current_info.st_mode) or stat.S_ISLNK(current_info.st_mode):
                raise BackupError("Previous Manager settings are missing; manual recovery is required.")

    _remove_path(paths["stage_state"])
    _remove_path(paths["stage_env"])
    _sync_directory(state_dir.parent)
    if env_file.parent != state_dir.parent:
        _sync_directory(env_file.parent)


def recover_restore(
    *,
    state_dir: str | os.PathLike[str] = "/var/lib/waterwall-manager",
    env_file: str | os.PathLike[str] = "/etc/waterwall-manager/manager.env",
) -> dict[str, Any]:
    """Recover an interrupted restore; never start or stop the Manager service."""
    _require_service_stopped()
    state_path = Path(state_dir)
    env_path = Path(env_file)
    journal_path = _journal_path(state_path)
    if not os.path.lexists(journal_path):
        return {"status": "clean", "recovered": False}
    info = journal_path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise BackupError("Restore transaction journal has unsafe ownership or permissions.")
    journal = _read_journal(journal_path)
    paths = _transaction_paths(state_path, env_path, journal)
    _recover_paths(state_path, env_path, paths, journal["phase"])
    journal_path.unlink()
    _sync_directory(journal_path.parent)
    return {
        "status": "recovered",
        "recovered": True,
        "rollback_archive": journal.get("rollback_archive"),
        "phase": journal["phase"],
    }


def _manifest_and_members(archive_path: Path) -> tuple[dict[str, Any], dict[str, tarfile.TarInfo]]:
    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = archive.getmembers()
            manifest_stream = archive.extractfile(members[0])
            if manifest_stream is None:
                raise BackupError("Backup manifest cannot be read.")
            manifest = json.loads(manifest_stream.read(MAX_MANIFEST_BYTES + 1))
            member_map: dict[str, tarfile.TarInfo] = {}
            for member in members[1:]:
                member_map[_safe_member_path(member.name)] = member
            return manifest, member_map
    except BackupError:
        raise
    except (OSError, tarfile.TarError, json.JSONDecodeError, TypeError, KeyError):
        raise BackupError("Backup archive cannot be prepared for restore.") from None


def _validate_manifest_tree(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    expected: dict[str, dict[str, Any]] = {}
    for record in entries:
        name = _safe_member_path(record.get("path"))
        if name in expected:
            raise BackupError("Backup manifest contains duplicate paths.")
        expected[name] = record
    if expected.get("state", {}).get("type") != "directory":
        raise BackupError("Backup state root directory is missing.")
    if expected.get("manager.env", {}).get("type") != "file":
        raise BackupError("Backup Manager settings file is missing.")
    for name in expected:
        if name in {"state", "manager.env"}:
            continue
        if not name.startswith("state/"):
            raise BackupError("Backup contains an out-of-scope path.")
        parts = PurePosixPath(name).parts
        for index in range(1, len(parts)):
            parent = "/".join(parts[:index])
            if expected.get(parent, {}).get("type") != "directory":
                raise BackupError("Backup manifest is missing a parent directory.")
    return expected


def _write_stream_file(
    stream,
    target: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    owner_uid: int,
    owner_gid: int,
    mode: int,
) -> None:
    descriptor = -1
    try:
        descriptor = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        digest = hashlib.sha256()
        remaining = expected_size
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            while remaining:
                chunk = stream.read(min(64 * 1024, remaining))
                if not chunk:
                    raise BackupError("A backup file entry is truncated.")
                output.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            if stream.read(1):
                raise BackupError("A backup file entry exceeds its manifest size.")
            if digest.hexdigest() != expected_sha256:
                raise BackupError("A backup file does not match its manifest digest.")
            output.flush()
            os.fchown(output.fileno(), owner_uid, owner_gid)
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
    except BackupError:
        raise
    except OSError:
        raise BackupError("A Manager restore file could not be staged safely.") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _stage_archive(
    archive_path: Path,
    manifest: dict[str, Any],
    member_map: dict[str, tarfile.TarInfo],
    expected: dict[str, dict[str, Any]],
    *,
    stage_state: Path,
    stage_env: Path,
    state_uid: int,
    state_gid: int,
    env_gid: int,
) -> None:
    try:
        os.mkdir(stage_state, 0o700)
    except FileExistsError:
        raise BackupError("Restore staging path already exists.") from None
    except OSError:
        raise BackupError("Restore staging directories could not be created.") from None

    directory_records = sorted(
        (
            record
            for name, record in expected.items()
            if record["type"] == "directory" and name != "state"
        ),
        key=lambda record: (len(PurePosixPath(record["path"]).parts), record["path"]),
    )
    for record in directory_records:
        relative = PurePosixPath(record["path"]).relative_to("state")
        target = stage_state.joinpath(*relative.parts)
        try:
            target.mkdir(mode=0o700)
        except OSError:
            raise BackupError("A Manager restore directory could not be staged safely.") from None

    try:
        with tarfile.open(archive_path, mode="r:gz") as archive:
            for name, record in sorted(expected.items()):
                if record["type"] != "file":
                    continue
                member = member_map.get(name)
                if member is None or not member.isreg():
                    raise BackupError("A backup file entry is missing or not regular.")
                stream = archive.extractfile(member)
                if stream is None:
                    raise BackupError("A backup file entry cannot be read.")
                if name == "manager.env":
                    target = stage_env
                    owner_uid = 0
                    owner_gid = env_gid
                else:
                    relative = PurePosixPath(name).relative_to("state")
                    target = stage_state.joinpath(*relative.parts)
                    owner_uid = state_uid
                    owner_gid = state_gid
                _write_stream_file(
                    stream,
                    target,
                    expected_size=record["size"],
                    expected_sha256=record["sha256"],
                    owner_uid=owner_uid,
                    owner_gid=owner_gid,
                    mode=record["mode"],
                )
    except BackupError:
        raise
    except (OSError, tarfile.TarError):
        raise BackupError("Backup archive could not be staged.") from None

    for record in sorted(
        (item for item in expected.values() if item["type"] == "directory"),
        key=lambda item: (-len(PurePosixPath(item["path"]).parts), item["path"]),
    ):
        name = record["path"]
        target = stage_state if name == "state" else stage_state.joinpath(
            *PurePosixPath(name).relative_to("state").parts
        )
        try:
            os.chown(target, state_uid, state_gid)
            os.chmod(target, record["mode"])
            _sync_directory(target)
        except OSError:
            raise BackupError("Manager restore directory ownership or permissions could not be set.") from None

    _sync_directory(stage_state.parent)
    _sync_directory(stage_env.parent)


def restore_backup(
    *,
    archive: str | os.PathLike[str],
    rollback_output: str | os.PathLike[str],
    state_dir: str | os.PathLike[str] = "/var/lib/waterwall-manager",
    env_file: str | os.PathLike[str] = "/etc/waterwall-manager/manager.env",
    confirm_restore: bool = False,
) -> dict[str, Any]:
    """Restore Manager state only, after the operator stops the Manager service."""
    if not confirm_restore:
        raise BackupError("Explicit confirmation is required: pass --confirm-restore.")
    _require_service_stopped()
    state_path = Path(state_dir)
    env_path = Path(env_file)
    state_info, env_info = _check_destination(state_path, env_path)
    journal_path = _journal_path(state_path)
    if os.path.lexists(journal_path):
        raise BackupError("An interrupted restore journal exists; run the recover command first.")

    archive_path = Path(archive)
    if not archive_path.is_absolute():
        raise BackupError("The source backup path must be absolute.")
    source_result = verify_backup(archive_path)
    rollback_path = Path(rollback_output)
    if not rollback_path.is_absolute():
        raise BackupError("The rollback archive path must be absolute.")
    if archive_path.resolve(strict=True) == rollback_path:
        raise BackupError("The source archive and rollback archive must be different files.")

    token = secrets.token_hex(16)
    stage_state = state_path.parent / f".{state_path.name}.restore-stage-{token}"
    old_state = state_path.parent / f".{state_path.name}.restore-old-{token}"
    stage_env = env_path.parent / f".{env_path.name}.restore-stage-{token}"
    old_env = env_path.parent / f".{env_path.name}.restore-old-{token}"

    # Preserve the exact pre-restore installation before preparing any replacement.
    create_backup(
        state_dir=state_path,
        env_file=env_path,
        output=rollback_path,
    )

    manifest, member_map = _manifest_and_members(archive_path)
    expected = _validate_manifest_tree(manifest["entries"])
    journal = {
        "format": "waterwall-manager-restore-transaction",
        "version": 1,
        "token": token,
        "phase": "staging",
        "state_dir": str(state_path),
        "env_file": str(env_path),
        "stage_state": str(stage_state),
        "old_state": str(old_state),
        "stage_env": str(stage_env),
        "old_env": str(old_env),
        "rollback_archive": str(rollback_path),
    }
    _write_journal(journal_path, journal)

    try:
        _stage_archive(
            archive_path,
            manifest,
            member_map,
            expected,
            stage_state=stage_state,
            stage_env=stage_env,
            state_uid=state_info.st_uid,
            state_gid=state_info.st_gid,
            env_gid=env_info.st_gid,
        )
        os.replace(state_path, old_state)
        journal["phase"] = "state_old_moved"
        _write_journal(journal_path, journal)
        os.replace(stage_state, state_path)
        journal["phase"] = "state_new_installed"
        _write_journal(journal_path, journal)
        os.replace(env_path, old_env)
        journal["phase"] = "env_old_moved"
        _write_journal(journal_path, journal)
        os.replace(stage_env, env_path)
        journal["phase"] = "env_new_installed"
        _write_journal(journal_path, journal)
        _sync_directory(state_path.parent)
        if env_path.parent != state_path.parent:
            _sync_directory(env_path.parent)
        journal["phase"] = "committed"
        _write_journal(journal_path, journal)
    except Exception as exc:
        try:
            persisted = _read_journal(journal_path)
            persisted_phase = persisted["phase"]
            _recover_paths(
                state_path,
                env_path,
                {
                    "stage_state": stage_state,
                    "old_state": old_state,
                    "stage_env": stage_env,
                    "old_env": old_env,
                },
                persisted_phase,
            )
            journal_path.unlink(missing_ok=True)
            _sync_directory(journal_path.parent)
        except Exception as recovery_error:
            raise BackupError(
                "Restore failed and automatic recovery could not finish. "
                f"Keep the transaction journal at {journal_path} and run the recover command. "
                f"Rollback archive: {rollback_path}. Recovery detail: {recovery_error}"
            ) from None
        if persisted_phase == "committed":
            return {
                "status": "restored",
                "source_archive": str(archive_path),
                "rollback_archive": str(rollback_path),
                "cleanup_pending": False,
                "service_action": "none",
                "contains_waterwall_configuration": False,
            }
        if isinstance(exc, BackupError):
            raise BackupError(
                f"Restore failed; the previous Manager state was restored. "
                f"Rollback archive: {rollback_path}. Cause: {exc}"
            ) from None
        raise BackupError(
            "Restore failed; the previous Manager state was restored. "
            f"Rollback archive: {rollback_path}."
        ) from None

    cleanup_pending = False
    try:
        _remove_path(old_state)
        _remove_path(old_env)
        _remove_path(stage_state)
        _remove_path(stage_env)
        _sync_directory(state_path.parent)
        if env_path.parent != state_path.parent:
            _sync_directory(env_path.parent)
        journal_path.unlink()
        _sync_directory(journal_path.parent)
    except OSError:
        cleanup_pending = True

    return {
        "status": "restored",
        "source_archive": str(archive_path),
        "rollback_archive": str(rollback_path),
        "cleanup_pending": cleanup_pending,
        "service_action": "none",
        "contains_waterwall_configuration": False,
    }
