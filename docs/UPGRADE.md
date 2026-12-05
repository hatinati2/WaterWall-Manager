# WaterWall Manager upgrade

## Scope and compatibility

The upgrade command updates the WaterWall Manager application from the latest `main` branch. It does not update the operating system packages, WaterWall Core, WaterWall binaries, WaterWall configuration, or any unrelated WaterWall systemd service. It refreshes the optional Manager-owned Agent listener unit while preserving its prior enabled/active state.

The command is intended for the standard installation created by `scripts/install.sh`:

- Source: `/opt/waterwall-manager/source`
- Python environment: `/opt/waterwall-manager/venv`
- Panel environment: `/etc/waterwall-manager/manager.env`
- Manager state: `/var/lib/waterwall-manager`
- Service: `waterwall-manager.service`
- Optional Agent listener: `waterwall-manager-agent.service` (installed disabled/inactive by default)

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
5. Stops `waterwall-manager.service` when it was active and stops the optional `waterwall-manager-agent.service` only when that listener was active before the upgrade.
6. Saves the previous source and Python environment, installs the staged source, creates a fresh virtual environment at the stable path, and installs the new backend.
7. Starts the Manager only when it was active before the upgrade, then checks the local health endpoint using the existing panel port and secret path.
8. Refreshes the ownership-stamped optional Agent listener unit without enabling it. On an installation or health-check failure, attempts to restore the previous source, Python environment, listener unit and the previous active state of both services.

The pre-upgrade archive is kept under `/var/backups/waterwall-manager/`. It is not deleted automatically after success or failure.

## Recovery and operational notes

- The backup contains Manager secrets and private keys and is **not encrypted**. The backup directory is root-owned with mode `0700`; transfer the archive only through an independently protected or encrypted channel.
- If the upgrade fails but automatic rollback succeeds, the Manager and Agent listener are restarted only if each was active before the upgrade. Previously inactive services remain inactive. The verified backup remains available.
- If automatic rollback is incomplete, the script prints the temporary recovery directory. Preserve that directory and the backup archive; inspect the Manager service and restore manually before retrying.
- If the Manager was inactive before the upgrade, it remains inactive. The command does not start it as a side effect.
- `manager.env`, Manager state, selected panel port, secret URL path and firewall rules are not rewritten. The Manager panel unit is not replaced; the optional Agent listener unit is refreshed only after its ownership stamp is verified, and its enabled/active state is preserved.
- The script does not run `apt upgrade`, change UFW rules, modify ports 80/443, operate on Production WaterWall services, or invoke the WaterWall binary.
- The panel remains HTTP-only and single-admin.

## Not included

The upgrade command does not remove the Manager account, environment file, state directory, backups, systemd units or installation root. The optional Agent listener remains disabled/inactive unless it was already enabled/active.
