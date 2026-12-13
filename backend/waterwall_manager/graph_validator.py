"""Validate complete WaterWall node config graphs.

This validator follows the published config-file shape and chain rules. It does
not execute WaterWall and does not infer that a custom binary supports a node.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from waterwall_manager.catalog_service import CatalogError, get_node_catalog
from waterwall_manager.layer_validator import (
    LayerContractError,
    analyze_node_connection,
    analyze_node_transition,
    analyze_registered_side_relation,
)
from waterwall_manager.node_schema_service import (
    NodeSchemaError,
    validate_node_config,
)

CONFIG_FIELDS = {
    "name",
    "author",
    "config-version",
    "core-minimum-version",
    "encrypted",
    "nodes",
    "variables",
}

# The docs inventory describes these as chain heads or control-chain heads.
EXPLICIT_HEADS = {
    "TcpListener",
    "UdpListener",
    "TcpUdpListener",
    "TunDevice",
    "RawSocket",
    "HintConnectionIN",
    "HintPacketIN",
    "AuthenticationClient",
    "TesterClient",
    "UdpStatelessSocket",
    "KeepAliveClient",
    "ConnectionFisherClient",
    "PacketGenerator",
    "StreamToPackets",
    # WaterWall documents Bridge as a standalone branch head which may also
    # terminate a branch when it is paired with another Bridge.
    "Bridge",
}

EXPLICIT_ENDS = {
    "TcpConnector",
    "UdpConnector",
    "TcpUdpConnector",
    "AuthenticationServer",
    "BlackHole",
    "TesterServer",
    "APIServer",
    "PacketSplitStream",
    "KeepAliveServer",
    "ConnectionFisherServer",
    "SpeedLimit",
    "Disturber",
    "PacketCounter",
    "IpOverrider",
    "JunkDatagramSender",
    "Bridge",
    "TunDevice",
    "RawSocket",
    "PingClient",
    "PingServer",
    "Ping6Client",
    "Ping6Server",
}


class GraphValidationError(RuntimeError):
    """Raised when the node inventory is unavailable for graph checks."""


def _issue(path: str, message: str) -> dict[str, str]:
    return {"path": path, "message": message}


def _is_head(node_type: Any, placement: str) -> bool:
    return (
        isinstance(node_type, str)
        and (
            node_type in EXPLICIT_HEADS
            or "chain head" in placement.casefold()
            or "head of" in placement.casefold()
        )
    )


def _is_end(node_type: Any, placement: str) -> bool:
    lowered = placement.casefold()
    return (
        isinstance(node_type, str)
        and (
            node_type in EXPLICIT_ENDS
            or "chain end" in lowered
            or "terminal node" in lowered
            or "terminal sink" in lowered
            or lowered.startswith("end of")
            or "end of a " in lowered
        )
    )


def _router_targets(node: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract documented named branch targets from Router and SniffRouter."""
    node_type = node.get("type")
    if not isinstance(node_type, str) or node_type not in {"Router", "SniffRouter"}:
        return []
    settings = node.get("settings")
    if not isinstance(settings, dict):
        return []

    if node_type == "Router":
        route_field = "rules"
    else:
        route_field = "routes"

    routes = settings.get(route_field)
    if not isinstance(routes, list):
        return []

    targets: list[tuple[str, str]] = []
    for index, route in enumerate(routes):
        if not isinstance(route, dict):
            continue
        if node_type == "Router":
            field = "target"
        else:
            # SniffRouter's canonical route target is "next"; "target" is a
            # documented compatibility alias. Count only the selected field
            # so one route cannot create two artificial incoming graph edges.
            field = "next" if isinstance(route.get("next"), str) and route["next"] else "target"
        target = route.get(field)
        if isinstance(target, str) and target:
            targets.append((f"settings.{route_field}[{index}].{field}", target))
    return targets


def _packet_split_targets(node: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract PacketSplitStream direct branch-entry references."""
    if node.get("type") != "PacketSplitStream":
        return []
    settings = node.get("settings")
    if not isinstance(settings, dict):
        return []
    targets: list[tuple[str, str]] = []
    for field in ("up", "down"):
        target = settings.get(field)
        if isinstance(target, str) and target:
            targets.append((f"settings.{field}", target))
    return targets


def _named_setting_target(
    node: dict[str, Any], fields: tuple[str, ...]
) -> tuple[str, str] | None:
    settings = node.get("settings")
    if not isinstance(settings, dict):
        return None
    for field in fields:
        target = settings.get(field)
        if isinstance(target, str) and target:
            return field, target
    return None


def _registered_layer_references(
    node: dict[str, Any],
) -> list[tuple[str, str, str, str, str]]:
    """Return config-visible references corresponding to WaterWall's registered side relations."""
    node_type = node.get("type")
    references: list[tuple[str, str, str, str, str]] = []
    if not isinstance(node_type, str):
        return references

    if node_type == "Bridge":
        pair = _named_setting_target(node, ("pair",))
        if pair:
            field, target = pair
            references.extend([
                (f"settings.{field}", target, "prev", "prev", "paired Bridge input"),
                (f"settings.{field}", target, "next", "next", "paired Bridge output"),
            ])
    elif node_type == "HalfDuplexClient":
        settings = node.get("settings")
        if isinstance(settings, dict):
            upload = settings.get("upload")
            if isinstance(upload, str) and upload:
                references.append(
                    ("settings.upload", upload, "next", "prev", "HalfDuplexClient upload/download paths")
                )
    elif node_type == "RealityServer":
        destination = _named_setting_target(node, ("destination",))
        if destination:
            field, target = destination
            references.append(
                (f"settings.{field}", target, "prev", "prev", "RealityServer destination branch")
            )
    elif node_type == "HttpProxyServer":
        fallback = _named_setting_target(node, ("fallback-node-name",))
        if fallback:
            field, target = fallback
            references.append(
                (f"settings.{field}", target, "prev", "prev", "HttpProxyServer fallback branch")
            )
    elif node_type in {"TlsServer", "VlessServer", "VmessServer", "TrojanServer"}:
        fallback = _named_setting_target(
            node, ("fallback-node-name", "fallback-node", "fallback")
        )
        if fallback:
            field, target = fallback
            references.append(
                (f"settings.{field}", target, "prev", "prev", f"{node_type} fallback branch")
            )
    return references


def validate_config_graph(document: dict[str, Any]) -> dict[str, Any]:
    """Validate node names, references, chain heads/ends, cycles and known node schemas."""
    try:
        catalog = get_node_catalog()
    except CatalogError as exc:
        raise GraphValidationError("WaterWall node catalog is unavailable") from exc

    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    def error(path: str, message: str) -> None:
        errors.append(_issue(path, message))

    def warning(path: str, message: str) -> None:
        warnings.append(_issue(path, message))

    for key in sorted(set(document) - CONFIG_FIELDS):
        warning(key, "Unknown config-file field is preserved; confirm support in the installed WaterWall build.")

    if not isinstance(document.get("name"), str) or not document["name"].strip():
        error("name", "The config file must have a non-empty name.")
    for key in ("config-version", "core-minimum-version"):
        if key in document and (type(document[key]) is not int or document[key] < 0):
            error(key, "Must be a non-negative integer.")
    if "encrypted" in document and type(document["encrypted"]) is not bool:
        error("encrypted", "Must be a JSON boolean.")
    if "variables" in document and not isinstance(document["variables"], dict):
        error("variables", "Must be an object.")

    nodes = document.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        return {
            "valid": False,
            "config_name": document.get("name") if isinstance(document.get("name"), str) else None,
            "node_count": 0,
            "errors": [_issue("nodes", "A WaterWall config must contain a non-empty nodes array.")],
            "warnings": warnings,
            "schema_nodes_checked": 0,
            "connections_checked": 0,
            "connection_checks": [],
            "runtime_validation_required": True,
            "message": "The config file does not contain a valid node graph.",
        }

    inventory = {item["type"]: item for item in catalog["nodes"]}
    by_name: dict[str, dict[str, Any]] = {}
    positions: dict[str, int] = {}
    schema_nodes_checked = 0

    for index, node in enumerate(nodes):
        path = f"nodes[{index}]"
        if not isinstance(node, dict):
            error(path, "Every nodes entry must be an object.")
            continue
        name = node.get("name")
        node_type = node.get("type")
        if not isinstance(name, str) or not name.strip():
            error(f"{path}.name", "Every node must have a non-empty name.")
            continue
        if name in by_name:
            error(f"{path}.name", f"Duplicate node name: {name}.")
            continue
        by_name[name] = node
        positions[name] = index
        if not isinstance(node_type, str) or not node_type:
            error(f"{path}.type", "Every node must have a non-empty type.")
            continue
        if node_type not in inventory:
            warning(
                f"{path}.type",
                f"{node_type} is not in the current public node inventory; the node object is preserved but cannot be schema-checked.",
            )
        elif node_type == "Template":
            error(f"{path}.type", "Template is a developer scaffold, not an end-user runtime node.")
        else:
            try:
                result = validate_node_config(node_type, node)
            except KeyError:
                # The node is catalogued but its exact reference schema has not
                # been extracted yet. Keep graph validation available.
                warning(
                    f"{path}.type",
                    f"No extracted field schema is available for {node_type}; only graph references are checked.",
                )
            except NodeSchemaError:
                error(
                    f"{path}.type",
                    "Reference schema validation failed; check the pinned schema catalogue.",
                )
            else:
                schema_nodes_checked += 1
                for issue in result["errors"]:
                    issue_path = issue["path"]
                    suffix = "" if issue_path == "$" else f".{issue_path}"
                    error(path + suffix, issue["message"])
                for issue in result["warnings"]:
                    issue_path = issue["path"]
                    suffix = "" if issue_path == "$" else f".{issue_path}"
                    warning(path + suffix, issue["message"])

    if not by_name:
        errors.append(_issue("nodes", "No node with a valid name was found."))

    # Build edges from ordinary next pointers and documented Router/SniffRouter
    # branch targets. The graph remains directed, as WaterWall's chain graph is.
    adjacency: dict[str, list[str]] = defaultdict(list)
    incoming: dict[str, list[str]] = defaultdict(list)
    edge_paths: dict[tuple[str, str], list[str]] = defaultdict(list)

    for name, node in by_name.items():
        index = positions[name]
        node_type = node.get("type")
        inventory_entry = inventory.get(node_type) if isinstance(node_type, str) else None
        placement = inventory_entry.get("common_placement", "") if inventory_entry else ""
        next_name = node.get("next")
        if "next" in node:
            if not isinstance(next_name, str) or not next_name:
                error(f"nodes[{index}].next", "next must be a non-empty node name when present.")
            else:
                edge_paths[(name, next_name)].append("next")
        for field_path, target in _router_targets(node):
            edge_paths[(name, target)].append(field_path)
        # PacketSplitStream binds both named branch instances below itself;
        # model those WaterWall previous-link bindings as directed edges.
        for field_path, target in _packet_split_targets(node):
            edge_paths[(name, target)].append(field_path)

        # HalfDuplexClient replaces its single next field with two named
        # transport paths. The download branch is the primary next chain.
        if node_type == "HalfDuplexClient":
            settings = node.get("settings")
            download = settings.get("download") if isinstance(settings, dict) else None
            upload = settings.get("upload") if isinstance(settings, dict) else None
            if isinstance(download, str) and download and isinstance(upload, str) and upload:
                edge_paths[(name, download)].append("settings.download")
                edge_paths[(name, upload)].append("settings.upload")

        if inventory_entry is not None and _is_end(node_type, placement) and "next" in node:
            warning(
                f"nodes[{index}].next",
                f"{node_type} is documented as a terminal node/chain end; verify this next edge is intentional.",
            )

    for (source, target), fields in edge_paths.items():
        source_index = positions[source]
        if target not in by_name:
            for field in fields:
                error(f"nodes[{source_index}].{field}", f"Target node '{target}' does not exist in this config.")
            continue
        if source == target:
            for field in fields:
                error(f"nodes[{source_index}].{field}", "A node cannot point to itself.")
            continue
        adjacency[source].append(target)
        incoming[target].append(source)

    # Reverse tunnels use a direction-changing Bridge boundary. The
    # published ReverseClient/ReverseServer references require these exact
    # immediate adjacencies; a generic layer-compatible edge is not enough.
    for name, node in by_name.items():
        node_type = node.get("type")
        if node_type == "ReverseClient":
            predecessors = incoming.get(name, [])
            direct_bridge = (
                len(predecessors) == 1
                and by_name[predecessors[0]].get("type") == "Bridge"
                and by_name[predecessors[0]].get("next") == name
                and "next" in edge_paths.get((predecessors[0], name), [])
            )
            if not direct_bridge:
                error(
                    f"nodes[{positions[name]}]",
                    "ReverseClient must have exactly one immediately preceding Bridge connected by Bridge.next; no node may be inserted between Bridge and ReverseClient.",
                )
        elif node_type == "ReverseServer":
            next_name = node.get("next")
            next_node = by_name.get(next_name) if isinstance(next_name, str) else None
            if next_node is None or next_node.get("type") != "Bridge":
                error(
                    f"nodes[{positions[name]}].next",
                    "ReverseServer.next must point directly to a Bridge; no node may be inserted between ReverseServer and Bridge.",
                )

    # Validate each concrete edge against the exact per-side WaterWall
    # layer contract. Router and PacketSplitStream named edges share this path.
    connection_checks: list[dict[str, Any]] = []
    for (source, target), fields in sorted(edge_paths.items()):
        if target not in by_name or source == target:
            continue
        try:
            check = analyze_node_connection(by_name[source], by_name[target])
        except LayerContractError:
            warning(
                f"nodes[{positions[source]}].{fields[0]}",
                "Layer compatibility was not checked because the pinned contract registry is unavailable.",
            )
            continue
        check["paths"] = fields
        connection_checks.append(check)
        issue_path = f"nodes[{positions[source]}].{fields[0]}"
        if check["status"] == "incompatible":
            error(issue_path, check["message"])
        elif check["status"] != "compatible":
            warning(issue_path, check["message"])

    branch_graph_edges: list[tuple[str, str, str]] = []
    # WaterWall also registers relationships between non-adjacent branch
    # sides during chaining. Resolve the name-based pairs that are explicit
    # in the configuration, rather than treating them as ordinary next edges.
    for name, node in by_name.items():
        node_type = node.get("type")
        settings = node.get("settings")
        references = _registered_layer_references(node)
        if node_type == "Bridge":
            pair = _named_setting_target(node, ("pair",))
            if pair:
                field, target = pair
                peer = by_name.get(target)
                if peer is None:
                    error(
                        f"nodes[{positions[name]}].settings.{field}",
                        f"Paired Bridge node '{target}' does not exist in this config.",
                    )
                elif peer.get("type") != "Bridge":
                    error(
                        f"nodes[{positions[name]}].settings.{field}",
                        f"Bridge.pair must name another Bridge node, not {peer.get('type')}.",
                    )
                else:
                    peer_pair = _named_setting_target(peer, ("pair",))
                    if peer_pair is None or peer_pair[1] != name:
                        error(
                            f"nodes[{positions[name]}].settings.{field}",
                            f"Bridge pair '{target}' must point back to '{name}' to form a reciprocal pair.",
                        )
        elif node_type == "HalfDuplexClient":
            if isinstance(settings, dict):
                upload = settings.get("upload")
                download = settings.get("download")
                has_upload = isinstance(upload, str) and bool(upload)
                has_download = isinstance(download, str) and bool(download)
                if has_upload != has_download:
                    error(
                        f"nodes[{positions[name]}].settings",
                        "HalfDuplexClient requires both settings.upload and settings.download, or neither.",
                    )
                if has_upload and has_download and "next" in node:
                    error(
                        f"nodes[{positions[name]}].next",
                        "Omit top-level next when HalfDuplexClient uses named upload/download paths.",
                    )
                if has_upload and has_download:
                    for field, target in (("upload", upload), ("download", download)):
                        other_predecessors = sorted(
                            predecessor
                            for predecessor in incoming.get(target, [])
                            if predecessor != name
                        )
                        if other_predecessors:
                            error(
                                f"nodes[{positions[name]}].settings.{field}",
                                f"HalfDuplexClient branch target '{target}' is already connected "
                                "to another previous tunnel.",
                            )
        elif node_type == "HalfDuplexServer":
            pair = _named_setting_target(node, ("pair",))
            if pair:
                field, target = pair
                primary = by_name.get(target)
                if primary is None:
                    error(
                        f"nodes[{positions[name]}].settings.{field}",
                        f"Primary HalfDuplexServer '{target}' does not exist in this config.",
                    )
                elif primary.get("type") != "HalfDuplexServer" or _named_setting_target(primary, ("pair",)):
                    error(
                        f"nodes[{positions[name]}].settings.{field}",
                        "HalfDuplexServer.pair must name a primary HalfDuplexServer whose settings.pair is absent.",
                    )
                else:
                    warning(
                        f"nodes[{positions[name]}].settings.{field}",
                        "WaterWall registers this secondary server's previous side against an internal owner tunnel "
                        "created by the primary server. That owner is not a standalone config node, so its exact "
                        "layer relation is reported as unknown rather than inferred from the primary's visible next.",
                    )
                    connection_checks.append({
                        "status": "unknown",
                        "kind": "registered-layer-relation",
                        "from_node": name,
                        "to_node": target,
                        "from_type": "HalfDuplexServer",
                        "to_type": "HalfDuplexServer",
                        "left_side": "prev",
                        "right_side": "prev",
                        "relation": "same",
                        "reason": "HalfDuplexServer secondary pairing",
                        "recommended_bridges": [],
                        "message": (
                            "The secondary server is coupled to an internal owner tunnel created by the primary. "
                            "The owner side is not independently named in JSON, so the exact registered layer "
                            "relation cannot be resolved from this config alone."
                        ),
                    })

        for field_path, target, left_side, right_side, reason in references:
            if (
                node_type not in {"Bridge", "HalfDuplexClient", "HalfDuplexServer"}
                and target != node.get("next")
            ):
                branch_graph_edges.append((name, target, field_path))
            if target not in by_name:
                error(
                    f"nodes[{positions[name]}].{field_path}",
                    f"Branch target '{target}' does not exist in this config.",
                )
                continue
            if target == name:
                error(
                    f"nodes[{positions[name]}].{field_path}",
                    "A node cannot reference itself as a paired or branch target.",
                )
                continue
            if node_type == "Bridge" and by_name[target].get("type") != "Bridge":
                continue
            left_neighbor: dict[str, Any] | None = None
            right_neighbor: dict[str, Any] | None = None
            if node_type == "Bridge":
                peer = by_name[target]
                if left_side == "prev":
                    left_predecessors = incoming.get(name, [])
                    right_predecessors = incoming.get(target, [])
                    if len(left_predecessors) == 1:
                        left_neighbor = by_name[left_predecessors[0]]
                    if len(right_predecessors) == 1:
                        right_neighbor = by_name[right_predecessors[0]]
                else:
                    left_next = node.get("next")
                    right_next = peer.get("next")
                    left_neighbor = by_name.get(left_next) if isinstance(left_next, str) else None
                    right_neighbor = by_name.get(right_next) if isinstance(right_next, str) else None
            elif node_type == "HalfDuplexClient":
                download = settings.get("download") if isinstance(settings, dict) else None
                left_neighbor = by_name.get(download) if isinstance(download, str) else None
                right_neighbor = node
            else:
                predecessors = incoming.get(name, [])
                if len(predecessors) == 1:
                    left_neighbor = by_name[predecessors[0]]
                # These nodes bind their named branch below themselves, so the
                # configured owner is the previous neighbor of the branch entry.
                right_neighbor = node

            try:
                relation = analyze_registered_side_relation(
                    node,
                    left_side,
                    by_name[target],
                    right_side,
                    left_neighbor=left_neighbor,
                    right_neighbor=right_neighbor,
                    relation="same",
                    reason=reason,
                )
            except LayerContractError:
                warning(
                    f"nodes[{positions[name]}].{field_path}",
                    "Registered branch-layer relation could not be checked because the pinned contract registry is unavailable.",
                )
                continue
            relation["paths"] = [field_path]
            connection_checks.append(relation)
            relation_path = f"nodes[{positions[name]}].{field_path}"
            if relation["status"] == "incompatible":
                error(relation_path, relation["message"])
            elif relation["status"] != "compatible":
                warning(relation_path, relation["message"])

    # Enforce the relative SameAs/Opposite constraints used by transparent
    # WaterWall middle nodes (for example SpeedLimit and DomainResolver).
    for name, current_node in by_name.items():
        for previous in incoming.get(name, []):
            for following in adjacency.get(name, []):
                try:
                    relation = analyze_node_transition(
                        by_name[previous], current_node, by_name[following]
                    )
                except LayerContractError:
                    relation = None
                if relation is None:
                    continue
                connection_checks.append(relation)
                relation_path = f"nodes[{positions[name]}]"
                if relation["status"] == "incompatible":
                    error(relation_path, relation["message"])
                elif relation["status"] != "compatible":
                    warning(relation_path, relation["message"])

    # Each PacketSplitStream branch is bound directly below the splitter.
    # WaterWall rejects a target that already has another previous tunnel.
    for name, node in by_name.items():
        if node.get("type") != "PacketSplitStream":
            continue
        for field_path, target in _packet_split_targets(node):
            if target not in by_name:
                continue
            other_predecessors = sorted(
                predecessor
                for predecessor in incoming.get(target, [])
                if predecessor != name
            )
            if other_predecessors:
                error(
                    f"nodes[{positions[name]}].{field_path}",
                    f"PacketSplitStream branch target '{target}' is already "
                    "connected to another previous tunnel.",
                )

    # Model named fallback/destination branches for reachability and cycle checks.
    # Their layer relationship is checked separately above because these are
    # non-adjacent WaterWall chain bindings, not ordinary next edges.
    for source, target, field_path in branch_graph_edges:
        if target not in by_name or target == source:
            continue
        other_predecessors = sorted(
            predecessor for predecessor in incoming.get(target, []) if predecessor != source
        )
        if other_predecessors:
            error(
                f"nodes[{positions[source]}].{field_path}",
                f"Branch target '{target}' is already connected to another previous tunnel.",
            )
        adjacency[source].append(target)
        incoming[target].append(source)

    heads: list[str] = []
    for name, node in by_name.items():
        node_type = node.get("type")
        inventory_entry = inventory.get(node_type) if isinstance(node_type, str) else None
        placement = inventory_entry.get("common_placement", "") if inventory_entry else ""
        if _is_head(node_type, placement):
            heads.append(name)
            if inventory_entry is None:
                warning(
                    f"nodes[{positions[name]}].type",
                    "This legacy/custom chain-head type is recognized by its documented role but has no current public schema.",
                )
        elif inventory_entry is None:
            warning(
                f"nodes[{positions[name]}].type",
                "Custom node placement cannot be classified from the public inventory; head/terminal checks are skipped for this node.",
            )
        elif not incoming.get(name):
            error(
                f"nodes[{positions[name]}]",
                "Node is not connected from another node and is not documented as a chain head.",
            )

    unknown_placements = any(
        not isinstance(node.get("type"), str) or node.get("type") not in inventory
        for node in by_name.values()
    )
    if not heads and unknown_placements:
        warning("nodes", "No documented chain head was found; custom node types prevent a complete head check.")
    elif not heads:
        error("nodes", "A config must contain at least one documented chain head.")

    for name, node in by_name.items():
        node_type = node.get("type")
        inventory_entry = inventory.get(node_type) if isinstance(node_type, str) else None
        if inventory_entry is None:
            continue
        placement = inventory_entry.get("common_placement", "")
        is_end = _is_end(node_type, placement)
        next_name = node.get("next")
        settings = node.get("settings")
        has_half_duplex_paths = (
            node_type == "HalfDuplexClient"
            and isinstance(settings, dict)
            and isinstance(settings.get("upload"), str)
            and bool(settings.get("upload"))
            and isinstance(settings.get("download"), str)
            and bool(settings.get("download"))
        )
        has_half_duplex_secondary_pair = (
            node_type == "HalfDuplexServer"
            and _named_setting_target(node, ("pair",)) is not None
        )
        if (
            not is_end
            and "next" not in node
            and not has_half_duplex_paths
            and not has_half_duplex_secondary_pair
        ):
            error(
                f"nodes[{positions[name]}].next",
                f"{node_type} is not documented as a chain end and must continue to another node.",
            )

    # Iterative DFS finds directed cycles, including cycles introduced by Router
    # branches, without risking Python recursion depth on larger configs.
    color: dict[str, int] = {}
    cycle_keys: set[tuple[str, ...]] = set()

    for root in by_name:
        if color.get(root, 0) != 0:
            continue
        path = [root]
        color[root] = 1
        frames: list[tuple[str, Any]] = [(root, iter(adjacency.get(root, [])))]
        while frames:
            current, targets = frames[-1]
            target = next(targets, None)
            if target is None:
                frames.pop()
                path.pop()
                color[current] = 2
                continue
            state = color.get(target, 0)
            if state == 0:
                color[target] = 1
                path.append(target)
                frames.append((target, iter(adjacency.get(target, []))))
            elif state == 1:
                cycle_start = path.index(target)
                cycle = tuple(path[cycle_start:] + [target])
                if cycle not in cycle_keys:
                    cycle_keys.add(cycle)
                    error(
                        f"nodes[{positions[current]}]",
                        "Circular chain detected: " + " -> ".join(cycle),
                    )


    errors.sort(key=lambda item: (item["path"], item["message"]))
    warnings.sort(key=lambda item: (item["path"], item["message"]))
    return {
        "valid": not errors,
        "config_name": document.get("name") if isinstance(document.get("name"), str) else None,
        "node_count": len(nodes),
        "chain_heads": sorted(heads),
        "schema_nodes_checked": schema_nodes_checked,
        "connections_checked": len(connection_checks),
        "connection_checks": connection_checks,
        "errors": errors,
        "warnings": warnings,
        "runtime_validation_required": True,
        "message": (
            "Graph and available reference-schema checks passed. Validate the complete config with the exact installed WaterWall binary before deployment."
            if not errors
            else "The WaterWall config graph contains validation errors."
        ),
    }

