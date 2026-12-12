#!/usr/bin/env python3
"""Regression checks for preserving an existing NodeSource runtime on Hiddify hosts."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts" / "install.sh"


def test_installer_reuses_a_working_existing_node_and_npm_runtime() -> None:
    script = INSTALLER.read_text(encoding="utf-8")

    assert "NODE_RUNTIME_READY=0" in script
    assert "node --version" not in script.split("apt-get update", 1)[0]
    assert "node -e 'process.exit(Number(process.versions.node.split" in script
    assert "NODE_RUNTIME_READY=1" in script
    assert "An existing Node.js runtime is older than 18" in script
    assert "Refusing to replace or upgrade it automatically" in script


def test_nodejs_and_npm_are_never_requested_in_the_same_apt_transaction() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    package_block = re.search(
        r"required_packages=\((.*?)\n\)",
        script,
        flags=re.DOTALL,
    )
    assert package_block is not None
    assert "\\n  nodejs\\n" not in package_block.group(1)
    assert "\\n  npm\\n" not in package_block.group(1)
    assert "required_packages+=(nodejs)" in script
    assert 'apt-get install -y --no-upgrade --no-install-recommends --no-remove "${required_packages[@]}"' in script

    npm_install = script.index('apt-get install -y --no-upgrade --no-install-recommends --no-remove npm')
    npm_guard = script.index('if ! command -v npm', script.index("apt-get update"))
    nodesource_guard = script.index('[[ "$nodejs_package_version" == *nodesource* ]]')
    assert npm_guard < nodesource_guard < npm_install


def test_node_source_conflict_fails_closed_without_replacing_nodejs() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert "NodeSource's nodejs" in script
    assert "conflicts with Ubuntu's npm package" in script
    assert "Refusing to install Ubuntu's conflicting npm package" in script
    assert "apt-get upgrade" not in script
    assert "apt-get dist-upgrade" not in script
    assert "apt-get autoremove" not in script


def test_installer_does_not_install_or_require_bubblewrap() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    package_block = re.search(
        r"required_packages=\\((.*?)\\n\\)",
        script,
        flags=re.DOTALL,
    )
    assert package_block is not None
    assert "bubblewrap" not in package_block.group(1)
    assert "bwrap" not in script


def test_existing_host_package_health_is_checked_before_package_changes() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    audit = script.index('dpkg --audit')
    apt_check = script.index('apt-get check')
    update = script.index('apt-get update')
    package_simulation = script.index('apt-get -s install')
    package_apply = script.index('apt-get install -y')
    assert audit < apt_check < update < package_simulation < package_apply
    assert "The host has unfinished package operations" in script
    assert "APT reports broken dependencies" in script
    assert "Repair it separately" in script


def test_all_apt_install_transactions_forbid_removing_or_upgrading_packages() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert 'apt-get -s install --no-upgrade --no-install-recommends --no-remove "${required_packages[@]}"' in script
    assert 'apt-get install -y --no-upgrade --no-install-recommends --no-remove "${required_packages[@]}"' in script
    assert 'apt-get -s install --no-upgrade --no-install-recommends --no-remove npm' in script
    assert 'apt-get install -y --no-upgrade --no-install-recommends --no-remove npm' in script
    assert "apt-get remove" not in script
    assert "apt-get autoremove" not in script


def test_existing_hiddify_and_waterwall_services_are_explicitly_out_of_scope() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert "Existing Hiddify, WaterWall and other tunnel services are outside the install scope" in script
    assert "Shared OS packages, Hiddify files/services/ports, firewall rules and unrelated WaterWall tunnels were left untouched." in script
    assert "systemctl stop hiddify" not in script
    assert "systemctl restart hiddify" not in script
    assert "apt-get remove" not in script
    assert "apt-get autoremove" not in script


def test_new_manager_state_directory_is_private_despite_host_home_mode() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    account_creation = script.index('useradd --system --user-group --home-dir /var/lib/waterwall-manager')
    mode_fix = script.index('chmod 0700 /var/lib/waterwall-manager', account_creation)
    ownership_check = script.index('stat -c \'%u:%g:%a\' /var/lib/waterwall-manager', mode_fix)
    next_step = script.index('log "Choose panel port and set the one administrator account."', account_creation)

    assert account_creation < mode_fix < ownership_check < next_step
    assert 'manager_uid="$(id -u waterwall-manager)"' in script
    assert 'manager_gid="$(id -g waterwall-manager)"' in script


def test_failed_install_rolls_back_only_this_attempt_and_restores_prior_settings() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert "trap cleanup_on_error EXIT" in script
    assert "INSTALL_COMMITTED=1" in script
    assert "rolling back this attempt only" in script
    assert "INSTALL_ROOT_CREATED=1" in script
    assert "INSTALL_ACCOUNT_CREATED=1" in script
    assert 'cp -a -- "$INSTALL_ENV_BACKUP" "$ENV_FILE"' in script
    assert "userdel --remove waterwall-manager" in script
    assert "wm_remove_created_asset" in script
    assert 'cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$SERVICE_FILE"' in script
    assert "Shared OS packages, Hiddify files/services/ports, firewall rules and unrelated WaterWall tunnels were left untouched." in script
    assert "apt-get remove" not in script
    assert "apt-get autoremove" not in script


def main() -> None:
    test_installer_reuses_a_working_existing_node_and_npm_runtime()
    test_nodejs_and_npm_are_never_requested_in_the_same_apt_transaction()
    test_node_source_conflict_fails_closed_without_replacing_nodejs()
    test_installer_does_not_install_or_require_bubblewrap()\n    test_existing_host_package_health_is_checked_before_package_changes()
    test_all_apt_install_transactions_forbid_removing_or_upgrading_packages()
    test_existing_hiddify_and_waterwall_services_are_explicitly_out_of_scope()
    test_new_manager_state_directory_is_private_despite_host_home_mode()
    test_failed_install_rolls_back_only_this_attempt_and_restores_prior_settings()
    print("Installer runtime and rollback regression tests passed.")


if __name__ == "__main__":
    main()
