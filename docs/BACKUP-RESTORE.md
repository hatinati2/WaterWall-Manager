# WaterWall Manager state backup

## Scope

The backup command protects WaterWall Manager's own installation state only. It includes:

- /etc/waterwall-manager/manager.env (the single-admin password hash, generated panel path, session secret, selected port and Manager settings).
- The complete private contents of /var/lib/waterwall-manager, including Manager SQLite databases, Agent registry, Agent CA material and Manager-to-Agent certificate identities when present.

It does NOT read or archive WaterWall core.json or node configuration files, WaterWall binaries, WaterWall services, unrelated host files, firewall rules, the Manager source checkout or its Python/frontend build environments. It never starts, stops or restarts a service and never changes production state.

SQLite databases are snapshotted through SQLite's online backup API. Committed WAL data is included; transient SQLite sidecar files are not copied as standalone files. The Manager CA and certificate provisioning lock files are coordinated during the snapshot and are not included.

## Create an archive

Run as root, using an absolute output path in a directory owned by root with mode 0700. Create that directory separately before running the command:

    install -d -o root -g root -m 0700 /root/waterwall-manager-backups
    /opt/waterwall-manager/venv/bin/waterwall-manager-backup create --output /root/waterwall-manager-backups/manager-backup.tar.gz

The archive is created with mode 0600; an existing archive is never overwritten. The command prints a JSON summary and SHA-256 digest. If it detects an unsafe permission, symlink, unsupported file, incomplete identity operation, missing settings file or unreadable database, it fails closed.

Custom paths can be supplied with --state-dir and --env-file. The command does not create missing state or settings directories.

## Verify an archive

    /opt/waterwall-manager/venv/bin/waterwall-manager-backup verify /root/waterwall-manager-backups/manager-backup.tar.gz

Verification checks the archive format, manifest, allowed paths, entry types, declared modes and sizes, and the SHA-256 digest of every file. It does not extract, restore, install or modify anything.

## Confidentiality and limitations

The archive is NOT encrypted. It contains the administrator password hash, panel path, session signing secret, Agent CA private key, Agent registry and any Manager server private keys. Keep it in a root-only directory and transfer/store it only using an independently protected or encrypted channel/media. Do not upload it to public storage, attach it to tickets, or commit it to Git.

## Restore an archive

Restore replaces only the existing Manager environment file and the Manager-owned state directory. It does not read or write WaterWall core.json, node configuration files, binaries, WaterWall services, unrelated host files, firewall rules, the Manager source checkout or its Python/frontend environments.

Before restoring, create and verify a fresh backup of the current installation. Then stop the Manager service separately:

    systemctl stop waterwall-manager.service

Run the restore command as root, using the same target paths as the installation:

    /opt/waterwall-manager/venv/bin/waterwall-manager-backup restore /root/waterwall-manager-backups/manager-backup.tar.gz --confirm-manager-stopped

The required flag is an explicit operator acknowledgement. The command does not invoke systemctl, independently check the service state, or start/stop/restart any service. Keep the Manager service stopped until the restore result and target files have been reviewed.

The restore process:

- Re-verifies the archive manifest, allowlisted paths, entry types, modes, sizes and file digests before writing anything.
- Extracts only regular files and directories into private staging paths beside the target locations; it does not use tarfile's general-purpose extraction helpers.
- Checks every restored SQLite database with SQLite's integrity check before replacing either target.
- Maps Manager state ownership to the currently installed Manager state directory's owner/group, and keeps manager.env root-owned using the target installation's group. Archived safe file modes are restored.
- Replaces the state directory and manager.env using same-parent renames. If either replacement fails, it attempts to restore both original targets before returning an error.
- Leaves a private rollback copy in place and reports cleanup pending if removal of the pre-restore copy fails.

The state directory and manager.env may reside on different filesystems, so the two renames are not one filesystem-level atomic operation. The Manager service must remain stopped during the operation; the restore command provides a rollback sequence across both targets rather than claiming a cross-filesystem atomic syscall. If automatic rollback is incomplete, preserve the hidden .rollback-* paths in the target parent directories for manual recovery.

A restore returns the Manager state and secrets to the versions in the selected archive. Sessions issued after that backup will no longer be valid. The archive is still unencrypted and must remain protected as described above.

Manager upgrade, uninstall, key rotation and post-restore service restart are separate operations and are not performed by this command.