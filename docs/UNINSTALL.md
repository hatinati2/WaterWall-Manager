# WaterWall Manager uninstall

## Interactive uninstall

For a guided terminal menu, run:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --interactive
```

Choose one of the following:

1. **Full uninstall with verified backups (default).** Removes the Manager
   application, settings/state, Agent identity and only a Core runtime whose
   Manager ownership verifies. It creates private Manager and Core recovery
   archives. The archives are not encrypted and may contain private keys,
   credentials and tunnel configs.
2. **Full uninstall without creating new backups.** Performs the same full
   removal, but creates no new recovery archives. Any older archives already
   under `/var/backups/waterwall-manager` are left untouched.
3. **Remove the panel only.** Removes the application and panel service while
   preserving Manager settings/state, account, Agent private state, existing
   panel backups and any Manager-owned Core runtime.
4. **Cancel.** Makes no changes.

Pressing Enter selects option 1. Every removal option asks for a separate
confirmation phrase; the no-backup option requires the exact phrase
`DELETE WITHOUT BACKUP`. The menu is available only in a real terminal and
requires root. It does not open firewall ports or touch unmanaged WaterWall
services, tunnels, configs or unrelated units.

Running the uninstaller with no arguments remains a read-only dry run.
Scripted/non-interactive use continues to use the explicit flags documented
in the sections below.

## Refreshing an older Core helper

The Core helper is installed separately from the Manager panel. Downloading a newer `uninstall.sh` alone does not update it. When a known daily-rotated Core log is rejected by an older installed helper, use the README's **Refresh an older Core helper before uninstall** command. The `--helper-only` mode verifies the existing helper against its installed SHA-256 ownership stamp, then replaces only the helper executable and matching stamp. It does not operate the Core service or touch systemd units, sockets, bridge files, sudoers rules, tunnel configs or tunnel state.

If the helper still rejects ownership after refresh, stop and investigate the exact new error rather than deleting files manually.

## Scope and ownership boundary

The uninstaller has three explicit modes. Running it without arguments is a read-only dry run.

- **--keep-state**: remove the Manager application and panel service, but preserve Manager settings, state, account and group. A Manager-owned Core runtime is also preserved.
- **--remove-state**: remove the Manager application, active Manager settings/state and its dedicated account/group, while preserving any Manager-owned Core runtime.
- **--remove-all**: remove the Manager application and active data plus the Core runtime installed by this Manager on this same host, but only when its ownership marker, binary hashes, config hashes, fixed systemd unit and directory contents all verify.

The ownership boundary is strict: the Manager never adopts or removes a manually installed, old, third-party or other-Manager WaterWall service/configuration. If the Core ownership record is absent, invalid, modified, or inconsistent with the files on disk, full uninstall refuses to remove those Core paths. It does not search for other WaterWall processes or units.

Full uninstall is local to the host where the command runs. It does not uninstall software on other VPSs or remote endpoints.

## Standard paths

Manager paths:

- Source and Python environment: /opt/waterwall-manager
- Manager environment: /etc/waterwall-manager/manager.env
- Manager state: /var/lib/waterwall-manager
- Private panel backup store: /var/lib/waterwall-manager-backups
- Manager systemd unit: /etc/systemd/system/waterwall-manager.service

Manager-owned Core paths, used only when the ownership marker verifies:

- Versioned binaries and current pointer: /opt/waterwall-manager-core
- Core config: /etc/waterwall-manager-core
- Core ownership marker, generated node config, staged candidate and config history: /var/lib/waterwall-manager-core
- Core logs: /var/log/waterwall-manager-core
- Dedicated Core unit: /etc/systemd/system/waterwall-manager-core.service
- Restricted lifecycle helper and its integrity stamp: /usr/local/libexec/waterwall-manager-core and /usr/local/libexec/waterwall-manager-core.sha256
- Manager-specific sudoers rule: /etc/sudoers.d/waterwall-manager-core

Private backup archives are written under /var/backups/waterwall-manager.

## Read-only previews

Preview the default panel-only removal:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run
```

Preview active Manager data removal while preserving Manager-owned Core:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run --remove-state
```

Preview full local removal, including the Manager-owned Core ownership preflight:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run --remove-all
```

Dry runs do not stop or disable services, create backups, remove files/accounts, change firewall rules or alter systemd settings. The full-mode preview verifies the Core ownership record and files but does not stop or change the Core service.

## Recover an interrupted installation

Use this mode only when the Manager installer stopped before creating
`waterwall-manager.service`. It validates the Manager-owned source checkout,
Python environment, dedicated account, settings/state directories and any
stamped Core helper assets before previewing removal. A missing Manager service
is not treated as an ordinary complete installation.

Run the read-only preview first:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --dry-run --recover-partial-install
```

If the preview identifies only the interrupted Manager installation and its
Manager-owned helper socket, remove that panel attempt and its active settings
with explicit confirmations:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --recover-partial-install --remove-state \
  --confirm-manager-only --confirm-remove-state
```

This recovery mode never performs full Core removal. A valid existing
Manager-owned Core runtime is preserved. It also never removes shared OS
packages, global sudoers files, UFW/provider firewall rules, unrelated systemd
units, or unmanaged WaterWall processes/tunnels. Unexpected files, symlinks,
unit drift or invalid ownership stamps stop the operation without guessing.
The verified Manager backup is retained under
`/var/backups/waterwall-manager`.

## Remove only the panel application

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --keep-state --confirm-manager-only
```

This removes the Manager source/Python environment and its Manager-owned systemd units. It stops only the optional Agent listener and waterwall-manager.service, and disables only those verified Manager-owned units. In --keep-state mode it preserves:

- manager.env, including the administrator password hash and panel secrets;
- the complete /var/lib/waterwall-manager state directory, including Agent identity, outbound profiles, and private listener configuration;
- the dedicated waterwall-manager account and primary group;
- a Manager-owned Core runtime, if present;
- the private panel backup store at /var/lib/waterwall-manager-backups, including its user-created backup archives;
- all existing and newly created root-owned uninstall/recovery archives.

## Remove the panel and active Manager state, but keep Core

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-state --confirm-manager-only --confirm-remove-state
```

This removes the active /etc/waterwall-manager and /var/lib/waterwall-manager directories, the private panel backup store at /var/lib/waterwall-manager-backups, and the dedicated service account and group. The private backup-store directory is removed only when its owner, mode and every archive filename/file metadata match the Manager backup contract; unexpected entries cause a safe refusal. The root-owned recovery archives under /var/backups/waterwall-manager are retained unless backup purge is explicitly confirmed. It refuses this mode if other users use the Manager group or if the settings directory contains unexpected files.

This mode deliberately preserves a Manager-owned Core runtime and its running/boot state. Use --remove-all to remove that Core installation too.

## Full uninstall: panel, data and Manager-owned Core

**Use this only when you intend to stop and remove the Manager-installed Core on this host.** Any tunnels currently running under that Manager-owned Core service will stop. This does not affect a separate manually installed WaterWall service.

First run the read-only preview and review every reported path:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run --remove-all
```

Then apply full removal with both explicit confirmations:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-all --confirm-manager-only --confirm-remove-all
```

For a disposable test host where no recovery archive is wanted, explicitly skip
both Manager and Manager-owned Core archives with the additional confirmations:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-all --confirm-manager-only --confirm-remove-all \
  --no-backup --confirm-no-backup
```

This does not create either archive and does not create the uninstall backup
directory solely for this operation. Any pre-existing archives are left
untouched. The in-progress uninstall still uses temporary staging and rollback
paths to recover automatically from an operation failure; once removal
completes, there is no recovery archive. Use only when that is intentional.

The default full-removal flow:

1. Creates and verifies a private backup of Manager settings and state.
   The separate /var/lib/waterwall-manager-backups directory is also removed
   after its directory ownership/mode and every archive name/file metadata have
   been checked against the Manager backup-store contract.
2. Stops and removes only waterwall-manager.service and the optional stamped Manager-owned waterwall-manager-agent.service unit. It preserves unrelated/custom systemd units and never edits firewall rules.
3. Asks the installed root helper to independently re-check the Core ownership marker, every recorded binary hash, the Manager-generated config hashes, the exact Core unit contents/path, and the expected directory entries.
4. Creates a separate Core backup, stops/disables only waterwall-manager-core.service, removes its verified binary/config/state/log directories and exact systemd unit, then reloads systemd.

When `--no-backup --confirm-no-backup` is explicitly selected, steps 1 and 4
skip archive creation. The service stop/disable, ownership verification and
fixed-path removal still occur; temporary transactional rollback staging is
retained only until the operation completes.
5. Removes the Manager application, active data/account, restricted helper, helper stamp and Manager-specific sudoers rule.

The Core helper stages its fixed owned paths before final deletion and attempts to restore their previous state if the systemd reload fails. The outer uninstaller also attempts to restore the Manager application and service if the Core removal command fails before account removal.

If the Core preflight finds an unknown file, changed hash, missing/invalid marker, unexpected symlink, unit drop-in or unit path, it fails closed and leaves the Core resources in place. Do not bypass this check by manually deleting the ownership marker or paths.

### Optional permanent deletion of backup archives

By default, the verified Manager and Core uninstall archives under /var/backups/waterwall-manager are retained as a recovery path. They are **not encrypted** and may include credentials, generated configs and private keys. The separate user backup store under /var/lib/waterwall-manager-backups is already removed by --remove-state and --remove-all.

To permanently delete the archives as part of full uninstall, add both flags:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-all --confirm-manager-only --confirm-remove-all \
  --purge-backups --confirm-purge-backups
```

This requires a separate confirmation and only removes root-owned, private archive files with the expected Manager archive names after a tar integrity listing succeeds. Unexpected files or directories in the backup directory cause the purge to stop. Once purged, those archives cannot be used for recovery.

## What is intentionally left behind

The uninstaller does not remove shared operating-system packages such as Python, Node.js, npm, Git, curl or ca-certificates. A legacy Bubblewrap package already present on a host is also left untouched under the shared-package policy; the current Manager neither installs nor uses it. It does not delete UFW or cloud/provider firewall rules, because older installations do not have a durable ownership record proving a rule belongs exclusively to this Manager. It does not remove unrelated systemd units, tunnels, configs, binaries, listeners, ports or files.

Review firewall rules separately only after confirming they were created for this Manager and are not shared with another service.

## Backup and rollback behavior

By default, every apply operation creates and verifies a Manager-only archive
before removing the application. Full removal also creates and verifies a
separate archive of the Manager-owned Core paths after stopping the Core
service. Both archives are root-owned/private under
/var/backups/waterwall-manager. The explicitly confirmed full-removal
`--no-backup` mode skips both archives; temporary in-progress rollback staging
is still used, but no post-removal recovery archive is retained.

The uninstaller validates the Manager service identity, systemd unit contract, source Git origin, local source changes, expected installation layout and service account/group. It refuses to delete unexpected files. When a failure occurs before account removal, it attempts to restore the Manager directories and service state. Preserve any rollback path reported under /run if automatic rollback is incomplete.

## Confidentiality

Backup archives are **not encrypted**. They can contain the administrator password hash, panel path, session secret, Agent CA material, Manager private keys, Core config and tunnel credentials. Keep /var/backups/waterwall-manager root-owned with mode 0700. Transfer archives only through an independently protected or encrypted channel. Do not upload archives to public storage, attach them to tickets or commit them to Git.

## Validation boundary

CI exercises shell syntax/CLI behavior, the Core lifecycle helper's ownership and uninstall routines, and destructive uninstaller scenarios on a disposable GitHub-hosted Ubuntu runner. The integration tests substitute the Manager systemd operations and Core helper to check the uninstaller's orchestration, retention modes, full removal, explicit no-backup mode, backup purge, failure handling and unrelated-resource sentinels. Core helper unit tests exercise its fixed paths, helper preflight, service rollback and ownership-check boundaries.

These tests do not constitute a real disposable VPS acceptance test. Do not test --apply on a production host just to validate the uninstaller.
