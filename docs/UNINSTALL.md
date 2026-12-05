# WaterWall Manager uninstall

## Scope

The uninstaller removes only the standard WaterWall Manager application. It does not uninstall, stop, restart, reconfigure or inspect a WaterWall Core service. It does not change WaterWall binaries, `core.json`, node configs, tunnel settings, unrelated systemd units, operating-system packages, ports 80/443, or firewall rules.

The standard paths are:

- Manager source and Python environment: `/opt/waterwall-manager`
- Manager environment: `/etc/waterwall-manager/manager.env`
- Manager state: `/var/lib/waterwall-manager`
- Manager systemd unit: `/etc/systemd/system/waterwall-manager.service`
- Private backup archives: `/var/backups/waterwall-manager`

The command validates ownership, permissions, service-unit paths, the dedicated service account and group, Git origin, local source changes and the known installation layout. It refuses to delete custom or unexpected files. Review a refusal manually rather than bypassing the checks.

## Dry run

Running without arguments is a read-only dry run:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh
```

To preview removal of the active Manager data as well:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run --remove-state
```

A dry run does not stop or disable the service, create a backup, remove files, change accounts, or alter firewall rules.

## Remove the application and preserve Manager state

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --keep-state --confirm-manager-only
```

This removes the Manager source/Python environment and its systemd unit, and stops/disables only `waterwall-manager.service`. It preserves:

- `manager.env`, including the administrator password hash and panel secrets;
- the complete `/var/lib/waterwall-manager` state directory;
- the dedicated `waterwall-manager` account and primary group;
- all existing and newly created backup archives.

The installer can later reuse the preserved service account only when its system UID, primary group, home and non-login shell match the expected dedicated Manager identity. It prompts for new panel credentials and writes new panel settings; preserved Manager state remains in place.

## Remove the active Manager state too

This operation requires both an explicit mode and a second confirmation:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-state --confirm-manager-only --confirm-remove-state
```

It also removes the active `/etc/waterwall-manager` and `/var/lib/waterwall-manager` directories and deletes the dedicated service account and group. The command refuses this mode if other users use the Manager group or if the settings directory contains unexpected files.

**The pre-uninstall backup is still retained.** This preserves a recovery path even when active state is removed. Existing archives are never deleted by the uninstaller. To permanently purge the remaining backups, review and delete `/var/backups/waterwall-manager` separately after considering that the archives contain secrets and private keys.

## Backup and rollback behavior

Every apply operation:

1. Stops the Manager service only if it was active before uninstall.
2. Creates a Manager-only archive using the installed `waterwall-manager-backup` command.
3. Verifies the archive before disabling or removing the application.
4. Disables only `waterwall-manager.service`, moves the Manager installation to a temporary same-filesystem rollback path, and removes only the expected Manager unit.
5. For state-removal mode, stages only the Manager state and settings directories before deleting the dedicated service account.
6. Reloads systemd after the Manager unit is removed.

When an operation fails before account removal, the script attempts to restore the prior directories and systemd unit, then restores the previous enabled/active state. If automatic rollback is incomplete, it prints the private recovery directory under `/run`; preserve that directory and the backup archive for manual recovery.

## Firewall and HTTP notes

The installer may have added an allow rule for the selected panel TCP port to an already-active UFW firewall. The uninstaller deliberately leaves all UFW and cloud/provider firewall rules untouched because a matching port rule may have existed before Manager installation or may be shared. Review and remove a Manager-only rule manually only after verifying its ownership and effect.

The panel is HTTP-only and single-admin. Removing it does not add HTTPS, redirects, TLS requirements or a replacement access path.

## Confidentiality

Backup archives are **not encrypted**. They contain the administrator password hash, panel path, session secret, Agent CA material and Manager private keys when present. Keep `/var/backups/waterwall-manager` root-owned with mode `0700`, and transfer archives only through an independently protected or encrypted channel. Do not upload archives to public storage, attach them to tickets or commit them to Git.

## Validation boundary

The uninstaller is a Manager-only operation. CI checks shell syntax and CLI safety/confirmation behavior, and also runs destructive acceptance scenarios on a disposable GitHub-hosted Ubuntu runner. The integration suite creates a fixture using the real Manager paths, substitutes a stateful `systemctl` test double, and exercises dry runs, both state-retention modes, backup creation/verification failures, rollback after a mid-uninstall failure, Manager-owned Core preservation/removal, and unmanaged-resource sentinels. The test refuses to run outside a Linux GitHub Actions runner and refuses to overwrite pre-existing fixture paths.

This CI acceptance is not a substitute for a separate, controlled staging-host acceptance using a disposable VPS. No Production system is operated by CI or by this change.

## Manager-owned Core runtime

If the optional WaterWall Core page was used to install a Manager-owned Core,
uninstall preserves its versioned binary, dedicated systemd unit, registered
configuration, and running/boot state. The restricted root helper and its
integrity stamp are retained because systemd uses the helper to verify the
registered Core configuration before starting it at boot. The Manager account's
sudoers permission is removed, so the web panel can no longer control that
runtime until the Manager is reinstalled. If no Manager-owned Core runtime
exists, the unused helper and stamp are removed as well.

This behavior applies only to /opt/waterwall-manager-core,
waterwall-manager-core.service and the helper installed by this Manager.
Existing unrelated WaterWall services and configs are never inspected or
changed. See [Core lifecycle](CORE-LIFECYCLE.md).

