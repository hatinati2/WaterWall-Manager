# WaterWall Manager upgrade

## Scope and compatibility

The upgrade command updates the WaterWall Manager application from the latest `main` branch. It does not update the operating system packages, WaterWall Core, WaterWall binaries, WaterWall configuration, or any WaterWall systemd service.

The command is intended for the standard installation created by `scripts/install.sh`:

- Source: `/opt/waterwall-manager/source`
- Python environment: `/opt/waterwall-manager/venv`
- Panel environment: `/etc/waterwall-manager/manager.env`
- Manager state: `/var/lib/waterwall-manager`
- Service: `waterwall-manager.service`

It refuses symlinked or non-root-owned install paths, a changed Manager systemd unit, an unexpected Git remote, or local source modifications. Custom installations must be reviewed and upgraded manually; the script does not guess their layout.

## Run an upgrade

Run from an interactive root shell or with sudo:

```bash
sudo bash /opt/waterwall-manager/source/scripts/upgrade.sh
```

The command always targets the latest commit on `main`. Review the repository changes and CI results before running it on a host.

## What the command does

1. Checks the standard installation paths, ownership, file modes, systemd unit paths, source Git remote and clean working tree.
2. Clones the latest `main` into a temporary directory under `/opt/waterwall-manager`.
3. Builds the frontend in the temporary checkout before touching the installed application.
4. Creates a Manager-only backup using `waterwall-manager-backup` and verifies the resulting archive.
5. Stops only `waterwall-manager.service`, and only when it was active before the upgrade.
6. Saves the previous source and Python environment, installs the staged source, creates a fresh virtual environment at the stable path, and installs the new backend.
7. Starts the Manager only when it was active before the upgrade, then checks the local health endpoint using the existing panel port and secret path.
8. On an installation or health-check failure, attempts to restore the previous source and Python environment and return the service to its previous active state.

The pre-upgrade archive is kept under `/var/backups/waterwall-manager/`. It is not deleted automatically after success or failure.

## Recovery and operational notes

- The backup contains Manager secrets and private keys and is **not encrypted**. The backup directory is root-owned with mode `0700`; transfer the archive only through an independently protected or encrypted channel.
- If the upgrade fails but automatic rollback succeeds, the previous Manager service is restarted only if it was active before the upgrade. The verified backup remains available.
- If automatic rollback is incomplete, the script prints the temporary recovery directory. Preserve that directory and the backup archive; inspect the Manager service and restore manually before retrying.
- If the Manager was inactive before the upgrade, it remains inactive. The command does not start it as a side effect.
- `manager.env`, Manager state, selected port, secret URL path, firewall rules and the installed systemd unit are not rewritten.
- The script does not run `apt upgrade`, change UFW rules, modify ports 80/443, operate on Production WaterWall services, or invoke the WaterWall binary.
- The panel remains HTTP-only and single-admin.

## Not included

Uninstall is a separate roadmap item. The upgrade command does not remove the Manager account, environment file, state directory, backups, systemd unit or installation root.
