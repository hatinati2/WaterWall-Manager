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

This first increment provides backup creation and integrity verification only. It does not yet implement restore, key rotation, Manager upgrade or uninstall. Restore must be delivered separately with an explicit target, ownership/mode restoration, consistency checks and an atomic rollback plan before this is described as a complete backup/restore workflow.