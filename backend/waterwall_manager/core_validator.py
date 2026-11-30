"""Validate a core.json document without changing files or restarting WaterWall.

The validator follows the checked-in documentation snapshot. Runtime/build-specific
checks remain mandatory before a configuration may be deployed.
"""
from __future__ import annotations

from typing import Any

LOGGERS = {"internal", "core", "network", "dns"}
LOG_LEVELS = {"verbose", "debug", "info", "warn", "error", "fatal", "silent"}
RAM_PROFILES = {"server", "client", "client-larger", "minimal", "ultralow"}
DOMAIN_STRATEGIES = {
    "prefer-ipv4",
    "prefer-ipv6",
    "only-ipv4",
    "only-ipv6",
    "accept-dns-returned-order",
}
DNS_FLAGS = {
    "usevc", "use-vc", "tcp", "primary", "igntc", "ignore-truncated",
    "norecurse", "no-recurse", "stayopen", "stay-open", "no-search",
    "no-aliases", "nocheckresp", "no-check-response", "edns",
    "no-default-server", "no-dflt-svr", "dns0x20",
}
MISC_INTEGER_RANGES = {
    "mtu": (68, 65535),
    "tcp-stack-receive-budget": (0, 1073741824),
    "lwip-memory-budget": (1048576, 9223372036854775807),
    "lwip-max-tcp-flows": (1, 4294967295),
    "lwip-max-udp-flows": (1, 4294967295),
    "lwip-max-tcp-listeners": (1, 4294967295),
    "lwip-max-tcp-segments": (1, 4294967295),
    "lwip-max-rx-wrappers": (1, 4294967295),
    "lwip-max-ooseq-pbufs": (1, 256),
}
DNS_INTEGER_RANGES = {
    "timeout-ms": (1, None),
    "max-timeout-ms": (1, None),
    "tries": (1, None),
    "query-cache-max-ttl": (0, None),
    "ndots": (0, 15),
    "udp-port": (1, 65535),
    "tcp-port": (1, 65535),
    "socket-send-buffer-size": (1, None),
    "socket-receive-buffer-size": (1, None),
    "edns-packet-size": (1, 65535),
    "udp-max-queries": (0, None),
}


def validate_core_config(config: dict[str, Any]) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    def error(path: str, message: str) -> None:
        errors.append({"path": path, "message": message})

    def warning(path: str, message: str) -> None:
        warnings.append({"path": path, "message": message})

    def unknown_keys(value: dict[str, Any], allowed: set[str], path: str) -> None:
        for key in sorted(set(value) - allowed):
            warning(f"{path}.{key}" if path else key, "Unknown key is preserved; confirm support in the installed WaterWall build.")

    if "configs" not in config:
        error("configs", "Required field is missing.")
    else:
        configs = config["configs"]
        if not isinstance(configs, list) or not configs:
            error("configs", "Must be a non-empty array of file paths.")
        elif any(not isinstance(item, str) or not item.strip() for item in configs):
            error("configs", "Every entry must be a non-empty string path.")

    top_allowed = {"configs", "windows-kill-switch", "log", "misc", "dns"}
    unknown_keys(config, top_allowed, "")

    if "windows-kill-switch" in config:
        if type(config["windows-kill-switch"]) is not bool:
            error("windows-kill-switch", "Must be a JSON boolean.")
        elif config["windows-kill-switch"]:
            warning("windows-kill-switch", "Windows packed-launcher feature only; requires WW_ENABLE_WINDOWS_KILL_SWITCH=ON and an eligible TunDevice owner.")

    # Logging section: this mirrors the actual core.json object shape.
    if "log" in config:
        log = config["log"]
        if not isinstance(log, dict):
            error("log", "Must be an object.")
        else:
            unknown_keys(log, {"path", *LOGGERS}, "log")
            if "path" in log and not isinstance(log["path"], str):
                error("log.path", "Must be a string.")
            for logger_name in LOGGERS:
                if logger_name not in log:
                    continue
                logger = log[logger_name]
                path = f"log.{logger_name}"
                if not isinstance(logger, dict):
                    error(path, "Must be an object.")
                    continue
                unknown_keys(logger, {"loglevel", "file", "console"}, path)
                if "loglevel" in logger:
                    level = logger["loglevel"]
                    if not isinstance(level, str) or level.casefold() not in LOG_LEVELS:
                        error(f"{path}.loglevel", "Must be one of VERBOSE, DEBUG, INFO, WARN, ERROR, FATAL, SILENT (case-insensitive).")
                if "file" in logger and not isinstance(logger["file"], str):
                    error(f"{path}.file", "Must be a string.")
                if "console" in logger and type(logger["console"]) is not bool:
                    error(f"{path}.console", "Must be a JSON boolean.")

    # Process-wide resource settings.
    if "misc" in config:
        misc = config["misc"]
        misc_allowed = {
            "workers", "ram-profile", "mtu", "splice", "tcp-tune",
            "tcp-stack-receive-budget", "lwip-memory-budget",
            "lwip-max-tcp-flows", "lwip-max-udp-flows",
            "lwip-max-tcp-listeners", "lwip-max-tcp-segments",
            "lwip-max-rx-wrappers", "lwip-max-ooseq-pbufs",
            "try-enabling-bbr", "libs-path",
        }
        if not isinstance(misc, dict):
            error("misc", "Must be an object.")
        else:
            unknown_keys(misc, misc_allowed, "misc")
            if "workers" in misc:
                workers = misc["workers"]
                if type(workers) is not int:
                    error("misc.workers", "Must be an integer.")
                elif workers <= 0:
                    warning("misc.workers", "Zero or a negative value falls back to the online logical CPU count.")
                elif workers > 254:
                    warning("misc.workers", "Values above 254 are capped to 254 by WaterWall.")
            if "ram-profile" in misc:
                profile = misc["ram-profile"]
                valid_string = isinstance(profile, str) and profile.casefold() in RAM_PROFILES
                valid_legacy = type(profile) is int and 0 <= profile <= 6
                if not (valid_string or valid_legacy):
                    error("misc.ram-profile", "Use server, client, client-larger, minimal, ultralow, or a legacy integer from 0 to 6.")
            for key, (minimum, maximum) in MISC_INTEGER_RANGES.items():
                if key not in misc:
                    continue
                value = misc[key]
                if type(value) is not int:
                    error(f"misc.{key}", "Must be an integer.")
                elif value < minimum or (maximum is not None and value > maximum):
                    error(f"misc.{key}", f"Must be in the range {minimum}..{maximum if maximum is not None else 'unbounded'}.")
            if "tcp-stack-receive-budget" in misc:
                value = misc["tcp-stack-receive-budget"]
                if type(value) is int and value not in (0,) and not 65536 <= value <= 1073741824:
                    error("misc.tcp-stack-receive-budget", "Must be 0 or an integer from 65536 through 1073741824.")
            for key in ("splice", "tcp-tune", "try-enabling-bbr"):
                if key in misc and type(misc[key]) is not bool:
                    error(f"misc.{key}", "Must be a JSON boolean.")
            if "libs-path" in misc and (not isinstance(misc["libs-path"], str) or not misc["libs-path"].strip()):
                error("misc.libs-path", "Must be a non-empty string path.")

    # Shared c-ares resolver settings.
    if "dns" in config:
        dns = config["dns"]
        dns_allowed = {
            "domain-strategy", "timeout-ms", "max-timeout-ms", "tries",
            "query-cache-max-ttl", "flags", "server-failover", "ndots",
            "udp-port", "tcp-port", "socket-send-buffer-size",
            "socket-receive-buffer-size", "edns-packet-size", "udp-max-queries",
            "rotate", "domains", "lookups", "resolvconf-path", "hosts-path",
            "sortlist", "servers",
        }
        if not isinstance(dns, dict):
            error("dns", "Must be an object.")
        else:
            unknown_keys(dns, dns_allowed, "dns")
            if "domain-strategy" in dns:
                strategy = dns["domain-strategy"]
                valid_string = isinstance(strategy, str) and strategy.casefold() in DOMAIN_STRATEGIES
                valid_legacy = type(strategy) is int and 0 <= strategy <= 4
                if not (valid_string or valid_legacy):
                    error("dns.domain-strategy", "Use a documented strategy name or legacy integer from 0 to 4.")
            for key, (minimum, maximum) in DNS_INTEGER_RANGES.items():
                if key not in dns:
                    continue
                value = dns[key]
                if type(value) is not int:
                    error(f"dns.{key}", "Must be an integer.")
                elif value < minimum or (maximum is not None and value > maximum):
                    error(f"dns.{key}", f"Must be in the range {minimum}..{maximum if maximum is not None else 'unbounded'}.")
            if "rotate" in dns and type(dns["rotate"]) is not bool:
                error("dns.rotate", "Must be a JSON boolean.")
            if "flags" in dns:
                flags = dns["flags"]
                if type(flags) is int:
                    if flags < 0:
                        error("dns.flags", "Numeric bitmasks must be non-negative.")
                    else:
                        warning("dns.flags", "Supported numeric c-ares flag bits are confirmed by the target runtime.")
                elif isinstance(flags, str):
                    if flags not in DNS_FLAGS:
                        error("dns.flags", "Unknown c-ares flag name.")
                elif isinstance(flags, list):
                    for index, flag in enumerate(flags):
                        if not isinstance(flag, str) or flag not in DNS_FLAGS:
                            error(f"dns.flags[{index}]", "Unknown c-ares flag name.")
                elif isinstance(flags, dict):
                    for name, enabled in flags.items():
                        if name not in DNS_FLAGS:
                            error(f"dns.flags.{name}", "Unknown c-ares flag name.")
                        if type(enabled) is not bool:
                            error(f"dns.flags.{name}", "Must be a JSON boolean.")
                else:
                    error("dns.flags", "Must be an integer bitmask, flag string, array of flag strings, or boolean object.")
            if "domains" in dns:
                domains = dns["domains"]
                if not isinstance(domains, list) or not domains:
                    error("dns.domains", "Must be a non-empty array of strings.")
                elif any(not isinstance(item, str) or not item.strip() for item in domains):
                    error("dns.domains", "Every item must be a non-empty string.")
            if "servers" in dns:
                servers = dns["servers"]
                if isinstance(servers, str):
                    if not servers.strip():
                        error("dns.servers", "Must not be empty.")
                elif isinstance(servers, list):
                    if not servers or any(not isinstance(item, str) or not item.strip() for item in servers):
                        error("dns.servers", "Must be a non-empty string array.")
                    elif any("," in item for item in servers):
                        error("dns.servers", "Array entries must not contain commas; use one server per item.")
                else:
                    error("dns.servers", "Must be a non-empty string or array of strings.")
            if "lookups" in dns:
                lookups = dns["lookups"]
                if not isinstance(lookups, str) or lookups not in {"b", "f", "bf", "fb"}:
                    error("dns.lookups", "Use b, f, bf, or fb without repeating a source.")
            for key in ("resolvconf-path", "hosts-path", "sortlist"):
                if key in dns and (not isinstance(dns[key], str) or not dns[key].strip()):
                    error(f"dns.{key}", "Must be a non-empty string.")
            if "server-failover" in dns:
                failover = dns["server-failover"]
                if not isinstance(failover, dict):
                    error("dns.server-failover", "Must be an object.")
                else:
                    unknown_keys(failover, {"retry-chance", "retry-delay-ms"}, "dns.server-failover")
                    if "retry-chance" in failover:
                        value = failover["retry-chance"]
                        if type(value) is not int or not 0 <= value <= 65535:
                            error("dns.server-failover.retry-chance", "Must be an integer from 0 through 65535.")
                    if "retry-delay-ms" in failover:
                        value = failover["retry-delay-ms"]
                        if type(value) is not int or value < 0:
                            error("dns.server-failover.retry-delay-ms", "Must be a non-negative integer.")

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "runtime_validation_required": True,
        "message": (
            "Documented core.json checks passed; validate this file with the exact installed WaterWall build before deployment."
            if not errors
            else "Configuration contains documented core.json validation errors."
        ),
    }
