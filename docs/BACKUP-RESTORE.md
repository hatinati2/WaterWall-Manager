# WaterWall Manager state backup

## Scope

The backup command protects WaterWall Manager's own installation state only. It includes:

- /etc/waterwall-manager/manager.env (the single-admin password hash, generated panel path, session secret, selected port and Manager settings).
- The complete private contents of /var/lib/waterwall-manager, including Manager SQLite databases, Agent registry, Agent CA material and Manager-to-Agent certificate identities when present.

It does NOT read or archive WaterWall core.json or node configuration files, WaterWall binaries, WaterWall services, unrelated host files, firewall rules, the Manager source checkout or its Python/frontend build environments. It never starts, stops or restarts a service and never changes production state.

SQLite databases are snapshotted through SQLite's online backup API. Committed WAL data is included; transient SQLite sidecar files are not copied as standalone files. The Manager CA and certificate provisioning lock files are coordinated during the snapshot and are not included.

## Create and verify from the panel

The authenticated Backups view can create and verify Manager-only archives without
granting the web service root privileges. The systemd unit provisions a separate
`/var/lib/waterwall-manager-backups` StateDirectory owned by `waterwall-manager`
with mode 0700. The API accepts only generated archive IDs, stores each file with
mode 0600, and never returns an absolute server path or archive contents.

The panel retains at most 50 archives and does not automatically delete older files.
It can list archives, create a new archive and run a full integrity verification.
It cannot download, delete or restore them. Each archive remains unencrypted and
contains the secrets described below.

For root-only CLI restore, first copy the service-owned archive to a root-owned
private directory. The copy is then checked by the root CLI before any restore:

    install -d -o root -g root -m 0700 /root/waterwall-manager-backups
    install -o root -g root -m 0600 \
      /var/lib/waterwall-manager-backups/manager-YYYYMMDDTHHMMSSZ-<id>.tar.gz \
      /root/waterwall-manager-backups/manager-backup.tar.gz
    /opt/waterwall-manager/venv/bin/waterwall-manager-backup verify /root/waterwall-manager-backups/manager-backup.tar.gz

Replace the example archive name with the exact ID displayed in the panel. Keep the
root-owned copy private; it is still not encrypted.

## Create an archive with the root-only CLI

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

Restore replaces only the existing Manager environment file and the Manager-owned state
directory. It does not read or write WaterWall core.json, node configuration files,
binaries, WaterWall services, unrelated host files, firewall rules, the Manager source
checkout or its Python/frontend environments.

The Backups panel can prepare a guided command checklist for an integrity-verified
archive. It does not stop or start services, does not call the restore CLI and does not
expose a restore API. The actual operation must be run locally as root.

### Prepare a root-owned copy

Use the exact archive ID displayed in the panel. Keep the directory root-owned and private:

    sudo install -d -o root -g root -m 0700 /root/waterwall-manager-restore
    sudo install -o root -g root -m 0600 \
      /var/lib/waterwall-manager-backups/<exact-archive-id>.tar.gz \
      /root/waterwall-manager-restore/selected.tar.gz
    sudo /opt/waterwall-manager/venv/bin/waterwall-manager-backup verify \
      /root/waterwall-manager-restore/selected.tar.gz

The archive is not encrypted. Do not copy it to public storage, attach it to tickets,
or commit it to source control.

### Stop and restore

First stop only the Manager unit:

    sudo systemctl stop waterwall-manager.service
    sudo systemctl show --property=ActiveState --value waterwall-manager.service

The second command should report exactly `inactive`. The restore CLI performs this check
itself using a trusted systemctl binary and refuses to proceed for `active`, `activating`,
`deactivating`, `failed`, unknown or unavailable states. A textual confirmation flag
alone is not sufficient.

Run the restore command with a new, non-existing path for the pre-restore safety archive:

    sudo /opt/waterwall-manager/venv/bin/waterwall-manager-backup restore \
      /root/waterwall-manager-restore/selected.tar.gz \
      --confirm-manager-stopped \
      --pre-restore-backup /root/waterwall-manager-restore/pre-restore.tar.gz

The CLI performs the following sequence before changing either restore target:

1. Confirms systemd reports `waterwall-manager.service` as exactly `inactive`.
2. Validates the selected archive's root ownership, private permissions, safe path,
   manifest and every file digest.
3. Creates a fresh backup of the current Manager state and `manager.env` at the
   `--pre-restore-backup` destination.
4. Fully verifies that new safety archive and confirms its SHA-256 digest matches the
   digest reported by the creation operation.
5. Checks the service state again after staging and immediately before the target
   swaps; if the service became active, it removes the staging paths and leaves the
   current state and settings untouched.

The pre-restore archive path must not already exist. Backups are never overwritten.
If creation or verification of the safety archive fails, the restore is not started.
The CLI never stops, starts, enables, disables, masks or restarts a service.

### Review and start

Start the Manager service only after the restore command reports `status: restored` and
the result has been reviewed:

    sudo systemctl start waterwall-manager.service
    sudo systemctl status waterwall-manager.service --no-pager

If the restore command reports an incomplete automatic rollback, do not start the service.
Preserve the hidden rollback paths and both verified archives for recovery.

The verified pre-restore archive can be used to return to the state that existed immediately
before the selected restore. Stop the Manager service again, then run a second restore with
a new safety-archive path:

    sudo systemctl stop waterwall-manager.service
    sudo /opt/waterwall-manager/venv/bin/waterwall-manager-backup restore \
      /root/waterwall-manager-restore/pre-restore.tar.gz \
      --confirm-manager-stopped \
      --pre-restore-backup /root/waterwall-manager-restore/pre-rollback.tar.gz

Start the service only after that command reports success.

A restored `manager.env` can contain an older generated panel URL and session-signing
secret. The URL may therefore change and existing sessions may become invalid; sign in
again using the restored panel path. The archive remains unencrypted and must stay private.

The state directory and `manager.env` may reside on different filesystems, so the two
renames are not one filesystem-level atomic operation. The restore command provides a
rollback sequence across both targets rather than claiming a cross-filesystem atomic
syscall. Manager upgrade, uninstall, key rotation and post-restore service restart remain
separate operations and are not performed by the CLI automatically.
