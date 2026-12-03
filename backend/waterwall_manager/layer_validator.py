"""Source-pinned WaterWall connection-layer compatibility checks.

This models only the public node metadata consumed by WaterWall's layer solver.
It is intentionally conservative: unknown nodes/relative constraints are warnings,
not hard failures. No WaterWall binary is executed here.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = REPOSITORY_ROOT / "catalog" / "node-layer-contracts.json"

_LAYER3 = 1
_LAYER4 = 2
_ANY_LAYER = _LAYER3 | _LAYER4
_STREAM = 1
_DATAGRAM = 2
_ANY_L4 = _STREAM | _DATAGRAM

_LAYER_TOKENS = {
    "kNodeLayer3": _LAYER3,
    "kNodeLayer4": _LAYER4,
    "kNodeLayerAnything": _ANY_LAYER,
    "kNodeLayer4Stream": _LAYER4,
    "kNodeLayer4Datagram": _LAYER4,
}
_QUALIFIER_TOKENS = {
    "kNodeLayer4Stream": _STREAM,
    "kNodeLayer4Datagram": _DATAGRAM,
}


class LayerContractError(RuntimeError):
    """Raised when the checked-in, source-pinned layer registry is unavailable."""


@lru_cache(maxsize=1)
def _load_registry() -> dict[str, Any]:
    try:
        value = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LayerContractError("WaterWall layer contract registry is unavailable") from exc
    if not isinstance(value, dict) or not isinstance(value.get("contracts"), dict):
        raise LayerContractError("WaterWall layer contract registry has an invalid shape")
    return value


def _tokens(value: str) -> set[str]:
    return {part.strip() for part in value.split("|") if part.strip()}


def _layer_domain(value: str) -> int:
    tokens = _tokens(value)
    if not tokens or "kNodeLayerNone" in tokens:
        return 0
    domain = 0
    for token in tokens:
        domain |= _LAYER_TOKENS.get(token, 0)
    # Relative-only masks constrain one side to follow the other side. Their
    # actual base layer is resolved by the WaterWall chain solver.
    if domain == 0 and tokens & {
        "kNodeLayerSameAsPrev",
        "kNodeLayerSameAsNext",
        "kNodeLayerOppositePrev",
        "kNodeLayerOppositeNext",
    }:
        return _ANY_LAYER
    return domain


def _l4_kinds(node_group: str, side_group: str) -> int:
    node_tokens = _tokens(node_group)
    side_tokens = _tokens(side_group)
    node_domain = _layer_domain(node_group)
    side_domain = _layer_domain(side_group)
    if not (node_domain & side_domain & _LAYER4):
        return 0
    node_qualifiers = 0
    side_qualifiers = 0
    for token in node_tokens:
        node_qualifiers |= _QUALIFIER_TOKENS.get(token, 0)
    for token in side_tokens:
        side_qualifiers |= _QUALIFIER_TOKENS.get(token, 0)
    return (node_qualifiers or _ANY_L4) & (side_qualifiers or _ANY_L4)


def _display_domain(domain: int) -> str:
    if domain == _LAYER3:
        return "L3 packet"
    if domain == _LAYER4:
        return "L4 connection"
    if domain == _ANY_LAYER:
        return "L3 packet or L4 connection"
    return "no compatible layer"


def _display_l4(kinds: int) -> str:
    if kinds == _STREAM:
        return "stream"
    if kinds == _DATAGRAM:
        return "datagram"
    if kinds == _ANY_L4:
        return "stream or datagram"
    return "no L4 payload kind"


def _effective_contract(node: dict[str, Any]) -> dict[str, Any] | None:
    node_type = node.get("type")
    if not isinstance(node_type, str):
        return None
    raw = _load_registry()["contracts"].get(node_type)
    if not isinstance(raw, dict):
        return None
    contract = dict(raw)
    settings = node.get("settings")
    settings = settings if isinstance(settings, dict) else {}

    if node_type == "PacketsToStream":
        protocol = settings.get("protocol", "both")
        if protocol == "tcp":
            contract["layer_group_next_node"] = "kNodeLayer4Stream"
        elif protocol == "udp":
            contract["layer_group_next_node"] = "kNodeLayer4Datagram"
    elif node_type == "UserController":
        mode = settings.get("payload-mode")
        if mode == "stream":
            contract["layer_group_prev_node"] = "kNodeLayer4Stream"
            contract["layer_group_next_node"] = "kNodeLayer4Stream"
        elif mode == "datagram":
            contract["layer_group_prev_node"] = "kNodeLayer4Datagram"
            contract["layer_group_next_node"] = "kNodeLayer4Datagram"
    elif node_type == "WireGuardServer" and settings.get("mode") == "connection":
        # WireGuardServer's onChain path inserts PacketsToConnection,
        # binding and UserController before the configured next node.
        contract["layer_group_next_node"] = "kNodeLayer4"
    return contract


def _bridge_suggestions(source_domain: int, target_domain: int, source_l4: int, target_l4: int) -> list[str]:
    if source_domain == _LAYER4 and target_domain == _LAYER3:
        if source_l4 == _DATAGRAM:
            return ["ConnectionToPackets (convert ordinary UDP connection flows to packets)"]
        if source_l4 == _STREAM:
            return [
                "ConnectionToPackets (convert ordinary TCP/UDP connection flows to packets)",
                "StreamToPackets (decode packet-framed data previously produced by PacketsToStream)",
            ]
        return [
            "ConnectionToPackets (convert ordinary TCP/UDP connection flows to packets)",
            "StreamToPackets (only when the stream carries PacketsToStream framing)",
        ]
    if source_domain == _LAYER3 and target_domain == _LAYER4:
        protocol = "tcp" if target_l4 == _STREAM else "udp" if target_l4 == _DATAGRAM else "both"
        return ["PacketsToConnection", f'PacketsToStream (set settings.protocol to "{protocol}")']
    if source_domain == _LAYER4 and target_domain == _LAYER4:
        if source_l4 == _STREAM and target_l4 == _DATAGRAM:
            return ["KcpClient", "QuicClient", "EnetClient", "GnsClient", "UdpOverTcpServer"]
        if source_l4 == _DATAGRAM and target_l4 == _STREAM:
            return ["KcpServer", "QuicServer", "EnetServer", "GnsServer", "UdpOverTcpClient"]
    return []


def analyze_node_connection(
    source: dict[str, Any], target: dict[str, Any]
) -> dict[str, Any]:
    """Compare source.next with target.prev using pinned WaterWall node metadata."""
    source_name = source.get("name") if isinstance(source.get("name"), str) else "unnamed"
    target_name = target.get("name") if isinstance(target.get("name"), str) else "unnamed"
    source_type = source.get("type") if isinstance(source.get("type"), str) else "unknown"
    target_type = target.get("type") if isinstance(target.get("type"), str) else "unknown"
    result: dict[str, Any] = {
        "from_node": source_name,
        "to_node": target_name,
        "from_type": source_type,
        "to_type": target_type,
        "status": "unknown",
        "from_output": "unknown",
        "to_input": "unknown",
        "recommended_bridges": [],
        "message": "",
    }

    from_contract = _effective_contract(source)
    to_contract = _effective_contract(target)
    if from_contract is None or to_contract is None:
        unknown = source_type if from_contract is None else target_type
        result["message"] = (
            f"Cannot determine this connection's layer contract because {unknown} has no "
            "source-pinned WaterWall metadata. Its configuration is preserved; verify this "
            "custom/legacy node against the installed build."
        )
        return result

    if from_contract.get("profile_hint") or to_contract.get("profile_hint"):
        hint = source_type if from_contract.get("profile_hint") else target_type
        result["message"] = (
            f"{hint} is a profile placeholder, not a runnable WaterWall input node. "
            "Replace it with a concrete input node before starting WaterWall."
        )
        return result

    if not from_contract.get("can_have_next", False):
        result["status"] = "incompatible"
        result["message"] = f"{source_type} cannot have a next node; remove the connection to {target_name}."
        return result
    if not to_contract.get("can_have_prev", False):
        result["status"] = "incompatible"
        result["message"] = f"{target_type} cannot have a previous node; it must be a chain head."
        return result

    from_group = str(from_contract["layer_group"])
    from_side = str(from_contract["layer_group_next_node"])
    to_group = str(to_contract["layer_group"])
    to_side = str(to_contract["layer_group_prev_node"])
    from_domain = _layer_domain(from_group) & _layer_domain(from_side)
    to_domain = _layer_domain(to_group) & _layer_domain(to_side)
    edge_domain = from_domain & to_domain
    from_l4 = _l4_kinds(from_group, from_side)
    to_l4 = _l4_kinds(to_group, to_side)

    result["from_output"] = _display_domain(from_domain)
    result["to_input"] = _display_domain(to_domain)
    if from_l4:
        result["from_output"] += f" ({_display_l4(from_l4)})"
    if to_l4:
        result["to_input"] += f" ({_display_l4(to_l4)})"

    if edge_domain == 0:
        result["status"] = "incompatible"
        result["recommended_bridges"] = _bridge_suggestions(from_domain, to_domain, from_l4, to_l4)
        result["message"] = (
            f"{source_type} outputs {result['from_output']}, but {target_type} accepts "
            f"{result['to_input']}. These WaterWall layer contracts do not overlap."
        )
        if result["recommended_bridges"]:
            result["message"] += (
                " Insert a compatible bridge between these nodes. Suggested intermediary: "
                + " or ".join(result["recommended_bridges"])
                + "."
            )
        return result

    if edge_domain == _LAYER4 and (from_l4 & to_l4) == 0:
        result["status"] = "incompatible"
        result["recommended_bridges"] = _bridge_suggestions(_LAYER4, _LAYER4, from_l4, to_l4)
        result["message"] = (
            f"Layer 4 is present on both sides, but the payload kinds differ: {source_type} "
            f"outputs {_display_l4(from_l4)} while {target_type} accepts {_display_l4(to_l4)}."
        )
        if result["recommended_bridges"]:
            result["message"] += (
                " Insert one of the suggested transport adapters between them: "
                + " or ".join(result["recommended_bridges"])
                + "."
            )
        return result

    if edge_domain & _LAYER4 and not (from_l4 & to_l4) and edge_domain & _LAYER3:
        result["status"] = "ambiguous"
        result["message"] = (
            "The L4 stream/datagram kinds do not overlap, although both nodes permit an L3 "
            "interpretation. The final layer depends on the surrounding chain constraints; "
            "confirm the complete chain with the installed WaterWall build."
        )
        return result

    result["status"] = "compatible"
    result["message"] = (
        f"Connection is compatible: {result['from_output']} can connect to {result['to_input']}."
    )
    return result


def _edge_layer_domain(source: dict[str, Any], target: dict[str, Any]) -> int | None:
    from_contract = _effective_contract(source)
    to_contract = _effective_contract(target)
    if from_contract is None or to_contract is None:
        return None
    if from_contract.get("profile_hint") or to_contract.get("profile_hint"):
        return None
    from_domain = _layer_domain(str(from_contract["layer_group"])) & _layer_domain(
        str(from_contract["layer_group_next_node"])
    )
    to_domain = _layer_domain(str(to_contract["layer_group"])) & _layer_domain(
        str(to_contract["layer_group_prev_node"])
    )
    return from_domain & to_domain


def analyze_node_transition(
    previous: dict[str, Any], current: dict[str, Any], following: dict[str, Any]
) -> dict[str, Any] | None:
    """Check WaterWall SameAs/Opposite constraints across a middle node's two links."""
    contract = _effective_contract(current)
    if contract is None or contract.get("profile_hint"):
        return None
    prev_mask = _tokens(str(contract["layer_group_prev_node"]))
    next_mask = _tokens(str(contract["layer_group_next_node"]))
    same = (
        "kNodeLayerSameAsNext" in prev_mask
        or "kNodeLayerSameAsPrev" in next_mask
    )
    opposite = (
        "kNodeLayerOppositeNext" in prev_mask
        or "kNodeLayerOppositePrev" in next_mask
    )
    if not same and not opposite:
        return None

    previous_domain = _edge_layer_domain(previous, current)
    following_domain = _edge_layer_domain(current, following)
    # A missing/unknown/individually invalid edge is diagnosed by the direct
    # edge validator. Do not cascade a second, less useful error here.
    if previous_domain is None or following_domain is None or not previous_domain or not following_domain:
        return None

    impossible = False
    if same and (previous_domain & following_domain) == 0:
        impossible = True
    if opposite:
        has_opposite_pair = bool(
            (previous_domain & _LAYER3 and following_domain & _LAYER4)
            or (previous_domain & _LAYER4 and following_domain & _LAYER3)
        )
        if not has_opposite_pair:
            impossible = True
    if not impossible:
        return {
            "status": "compatible",
            "kind": "relative-layer-relation",
            "through_node": current.get("name", "unnamed"),
            "from_node": previous.get("name", "unnamed"),
            "to_node": following.get("name", "unnamed"),
            "from_type": previous.get("type", "unknown"),
            "through_type": current.get("type", "unknown"),
            "to_type": following.get("type", "unknown"),
            "recommended_bridges": [],
            "message": (
                f"{current.get('type')} relative layer constraint can be satisfied by "
                "the surrounding links."
            ),
        }

    bridges: list[str] = []
    if previous_domain == _LAYER3 and following_domain == _LAYER4:
        bridges = _bridge_suggestions(_LAYER3, _LAYER4, 0, _ANY_L4)
    elif previous_domain == _LAYER4 and following_domain == _LAYER3:
        previous_contract = _effective_contract(previous)
        previous_l4 = (
            _l4_kinds(str(previous_contract["layer_group"]), str(previous_contract["layer_group_next_node"]))
            if previous_contract is not None
            else 0
        )
        bridges = _bridge_suggestions(_LAYER4, _LAYER3, previous_l4, 0)
    relation = "same layer" if same else "opposite layers"
    return {
        "status": "incompatible",
        "kind": "relative-layer-relation",
        "through_node": current.get("name", "unnamed"),
        "from_node": previous.get("name", "unnamed"),
        "to_node": following.get("name", "unnamed"),
        "from_type": previous.get("type", "unknown"),
        "through_type": current.get("type", "unknown"),
        "to_type": following.get("type", "unknown"),
        "recommended_bridges": bridges,
        "message": (
            f"{current.get('type')} requires its previous and next links to resolve to "
            f"{relation}, but the incoming link permits {_display_domain(previous_domain)} "
            f"and the outgoing link permits {_display_domain(following_domain)}. "
            "Move a layer-conversion bridge outside this node so both sides can satisfy "
            "the WaterWall relation."
        ),
    }


def analyze_registered_side_relation(
    left: dict[str, Any],
    left_side: str,
    right: dict[str, Any],
    right_side: str,
    *,
    left_neighbor: dict[str, Any] | None = None,
    right_neighbor: dict[str, Any] | None = None,
    relation: str = "same",
    reason: str,
) -> dict[str, Any]:
    """Compare resolved edges tied together by WaterWall's registered layer relation."""
    left_name = left.get("name", "unnamed")
    right_name = right.get("name", "unnamed")
    left_type = left.get("type", "unknown")
    right_type = right.get("type", "unknown")
    result: dict[str, Any] = {
        "status": "unknown",
        "kind": "registered-layer-relation",
        "from_node": left_name,
        "to_node": right_name,
        "from_type": left_type,
        "to_type": right_type,
        "left_side": left_side,
        "right_side": right_side,
        "relation": relation,
        "reason": reason,
        "recommended_bridges": [],
        "message": "",
    }
    if left_side not in {"prev", "next"} or right_side not in {"prev", "next"}:
        result["message"] = "The registered layer relation refers to an unsupported side."
        return result
    if left_neighbor is None or right_neighbor is None:
        result["message"] = (
            f"Cannot resolve the concrete neighboring edges for WaterWall's {reason} relation. "
            "Connect both branch sides before relying on this compatibility result."
        )
        return result

    contracts = (
        _effective_contract(left),
        _effective_contract(right),
        _effective_contract(left_neighbor),
        _effective_contract(right_neighbor),
    )
    if any(item is None or item.get("profile_hint") for item in contracts):
        result["message"] = (
            f"Cannot verify the {reason} layer relation because one of its branch nodes has "
            "no source-pinned runtime layer contract."
        )
        return result

    left_domain = (
        _edge_layer_domain(left_neighbor, left)
        if left_side == "prev"
        else _edge_layer_domain(left, left_neighbor)
    )
    right_domain = (
        _edge_layer_domain(right_neighbor, right)
        if right_side == "prev"
        else _edge_layer_domain(right, right_neighbor)
    )
    if left_domain is None or right_domain is None:
        result["message"] = (
            f"Cannot determine the resolved L3/L4 domains for WaterWall's {reason} relation."
        )
        return result

    if left_side == "prev":
        result["left_edge"] = f"{left_neighbor.get('name', 'unnamed')} → {left_name}"
    else:
        result["left_edge"] = f"{left_name} → {left_neighbor.get('name', 'unnamed')}"
    if right_side == "prev":
        result["right_edge"] = f"{right_neighbor.get('name', 'unnamed')} → {right_name}"
    else:
        result["right_edge"] = f"{right_name} → {right_neighbor.get('name', 'unnamed')}"

    if left_domain == 0 or right_domain == 0:
        result["status"] = "incompatible"
        result["message"] = (
            f"WaterWall's {reason} relation includes an incompatible edge: "
            f"{result['left_edge']} resolves to {_display_domain(left_domain)} and "
            f"{result['right_edge']} resolves to {_display_domain(right_domain)}."
        )
        return result

    relation_ok = bool(left_domain & right_domain) if relation == "same" else bool(
        (left_domain & _LAYER3 and right_domain & _LAYER4)
        or (left_domain & _LAYER4 and right_domain & _LAYER3)
    )
    if not relation_ok:
        expected = "the same L3/L4 layer" if relation == "same" else "opposite L3/L4 layers"
        result["status"] = "incompatible"
        result["message"] = (
            f"WaterWall requires the two edges in its {reason} relation to resolve to {expected}, "
            f"but {result['left_edge']} resolves to {_display_domain(left_domain)} and "
            f"{result['right_edge']} resolves to {_display_domain(right_domain)}."
        )
        return result

    result["status"] = "compatible"
    result["message"] = (
        f"WaterWall's {reason} relation is compatible: {result['left_edge']} and "
        f"{result['right_edge']} resolve to the {relation} layer."
    )
    return result


def connection_contract_summary(node_type: str, node: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """Expose the effective, source-pinned contract for the Tunnel Builder palette."""
    candidate = {"type": node_type, "settings": {}} if node is None else node
    contract = _effective_contract(candidate)
    if contract is None:
        return None
    return {
        "layer_group": contract["layer_group"],
        "previous": contract["layer_group_prev_node"],
        "next": contract["layer_group_next_node"],
        "can_have_prev": contract["can_have_prev"],
        "can_have_next": contract["can_have_next"],
        "semantic_role": contract.get("semantic_role", "data"),
        "profile_hint": bool(contract.get("profile_hint")),
        "source_path": contract["source_path"],
    }
