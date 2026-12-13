from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_agent_prepare_documentation_does_not_claim_isolated_startup_validation() -> None:
    paths = (
        ROOT / "docs" / "AGENT-LISTENER.md",
        ROOT / "docs" / "AGENT-DEPLOYMENT-PREPARE.md",
        ROOT / "docs" / "MULTI-TUNNEL-DEPLOYMENT.md",
    )
    for path in paths:
        content = path.read_text(encoding="utf-8").casefold()
        assert "isolated startup validation" not in content
        assert "isolated startup acceptance" not in content


def test_agent_prepare_documentation_keeps_operational_acceptance_as_a_staging_gate() -> None:
    listener = (ROOT / "docs" / "AGENT-LISTENER.md").read_text(encoding="utf-8")
    prepare = (ROOT / "docs" / "AGENT-DEPLOYMENT-PREPARE.md").read_text(encoding="utf-8")
    multi_tunnel = (ROOT / "docs" / "MULTI-TUNNEL-DEPLOYMENT.md").read_text(encoding="utf-8")

    assert "runtime sandbox" in listener
    assert "explicitly authorized non-production staging gate" in listener
    assert "runtime sandbox" in prepare
    assert "explicitly authorized non-production staging gate" in prepare
    assert "runtime sandbox" in multi_tunnel
    assert "authorized non-production" in multi_tunnel
