#!/usr/bin/env python3
"""Static integration checks for the Manager Core helper systemd bridge."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "scripts" / "install.sh").read_text(encoding="utf-8")
UPGRADER = (ROOT / "scripts" / "upgrade.sh").read_text(encoding="utf-8")
UNINSTALLER = (ROOT / "scripts" / "uninstall.sh").read_text(encoding="utf-8")
DROPIN_INSTALLER = (
    ROOT / "scripts" / "lib" / "install-core-service-override.sh"
).read_text(encoding="utf-8")
DROPIN = (
    ROOT / "deploy" / "systemd" / "waterwall-manager.service.d" / "20-core-helper.conf"
).read_text(encoding="utf-8")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


INSTALL_CALL = 'bash "$SOURCE_DIR/scripts/lib/install-core-service-override.sh"'
require(INSTALL_CALL in INSTALLER, "Fresh installation does not install the Core helper drop-in.")
require(
    INSTALLER.index('"$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$SERVICE_FILE"')
    < INSTALLER.index(INSTALL_CALL)
    < INSTALLER.index('systemctl enable --now "$SERVICE_NAME"'),
    "Fresh installation must install and reload the drop-in after the unit copy and before service start.",
)

require(INSTALL_CALL in UPGRADER, "Upgrade does not install the Core helper drop-in.")
require(
    UPGRADER.index(INSTALL_CALL)
    < UPGRADER.index('systemctl start "$SERVICE_NAME"', UPGRADER.index(INSTALL_CALL)),
    "Upgrade must install and reload the drop-in before starting the upgraded Manager.",
)

require("MANAGER_CORE_DROPIN_PRESENT=0" in UNINSTALLER, "Uninstaller does not track the owned drop-in.")
require('cmp -s "$CORE_HELPER_DROPIN_SOURCE" "$CORE_HELPER_DROPIN"' in UNINSTALLER,
        "Uninstaller does not compare the installed drop-in with the trusted source.")
require('[[ "$dropin_paths" == "$CORE_HELPER_DROPIN" ]]' in UNINSTALLER,
        "Uninstaller does not verify systemd's exact loaded drop-in path.")
require('rm -- "$CORE_HELPER_DROPIN"' in UNINSTALLER,
        "Uninstaller does not remove the exact Manager-owned drop-in.")
require('install -o root -g root -m 0644 "$ROLLBACK_DIR/20-core-helper.conf" "$CORE_HELPER_DROPIN"' in UNINSTALLER,
        "Uninstaller rollback does not restore the exact Manager-owned drop-in.")

require("NoNewPrivileges=false" in DROPIN, "The service drop-in does not permit the restricted sudo helper.")
require("RestrictSUIDSGID=false" in DROPIN, "The service drop-in still blocks setuid sudo.")
for expected in (
    "ReadWritePaths=/run",
    "ReadWritePaths=-/opt/waterwall-manager-core",
    "ReadWritePaths=-/etc/waterwall-manager-core",
    "ReadWritePaths=-/var/lib/waterwall-manager-core",
    "ReadWritePaths=-/var/log/waterwall-manager-core",
    "ReadWritePaths=/etc/systemd/system",
):
    require(expected in DROPIN, f"Missing required systemd sandbox exception: {expected}")

require('cmp -s "$OVERRIDE_SOURCE" "$OVERRIDE_PATH"' in DROPIN_INSTALLER,
        "Drop-in installer does not reject modified existing definitions.")
require('[[ "$entry" == "$OVERRIDE_PATH" ]]' in DROPIN_INSTALLER,
        "Drop-in installer does not reject additional unowned files.")

print("Manager Core helper systemd bridge integration checks passed.")
