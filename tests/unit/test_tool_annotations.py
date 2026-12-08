"""MCP tool annotations: all four hints, as booleans, follow RISK_CLASSIFICATION and IDEMPOTENCY."""

import asyncio
from typing import Any, Dict

import pytest

from active_directory_mcp.policy import IDEMPOTENCY, RISK_CLASSIFICATION, Risk
from active_directory_mcp.registry import MULTI_DOMAIN_TOOLS, tool_annotations
from tests.support.tool_surface import _offline_env

EXPECTED = {
    Risk.READ: (True, False),
    Risk.WRITE: (False, False),
    Risk.DESTRUCTIVE: (False, True),
}
HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")


def _stdio_annotations() -> Dict[str, Any]:
    with _offline_env("active_directory_mcp.server"):
        from active_directory_mcp.server import ActiveDirectoryMCPServer

        server = ActiveDirectoryMCPServer()
        return {tool.name: tool.annotations for tool in server._tools}


def _http_annotations() -> Dict[str, Any]:
    with _offline_env("active_directory_mcp.server_http"):
        from active_directory_mcp.server_http import ActiveDirectoryMCPHTTPServer

        server = ActiveDirectoryMCPHTTPServer()
        tools = asyncio.run(server.mcp.list_tools())
        return {tool.name: tool.annotations for tool in tools}


@pytest.mark.parametrize("collect", [_stdio_annotations, _http_annotations], ids=["stdio", "http"])
def test_every_tool_advertises_its_risk_class(collect: Any) -> None:
    annotations = collect()
    assert set(annotations) == set(RISK_CLASSIFICATION) - MULTI_DOMAIN_TOOLS
    for name, hints in annotations.items():
        assert hints is not None, name
        expected = EXPECTED[RISK_CLASSIFICATION[name]]
        assert (hints.readOnlyHint, hints.destructiveHint) == expected, name
        # The wire form must carry every hint as a boolean (some directories reject a gap).
        wire = hints.model_dump(mode="json")
        assert all(type(wire.get(hint)) is bool for hint in HINTS), (name, wire)
        assert hints == tool_annotations(name), name


def test_risk_class_counts() -> None:
    hints = [tool_annotations(name) for name in RISK_CLASSIFICATION]
    assert sum(h.readOnlyHint for h in hints) == 25  # 24 + list_domains
    assert sum(not h.readOnlyHint and not h.destructiveHint for h in hints) == 18
    assert sum(bool(h.destructiveHint) for h in hints) == 4
    assert sum(bool(h.idempotentHint) for h in hints) == 41
    assert not any(h.openWorldHint for h in hints)


def test_every_tool_has_four_boolean_hints() -> None:
    for name in RISK_CLASSIFICATION:
        hints = tool_annotations(name)
        assert all(type(getattr(hints, hint)) is bool for hint in HINTS), name


def test_every_write_and_destructive_tool_has_an_idempotency_decision() -> None:
    changing = {name for name, risk in RISK_CLASSIFICATION.items() if risk is not Risk.READ}
    assert set(IDEMPOTENCY) == changing
    assert {name for name, idempotent in IDEMPOTENCY.items() if not idempotent} == {
        "create_user",
        "create_group",
        "create_computer",
        "create_organizational_unit",
        "reset_user_password",
        "reset_computer_password",
    }


def test_unknown_tool_is_advertised_as_destructive() -> None:
    hints = tool_annotations("not_a_registered_tool")
    assert hints.readOnlyHint is False and hints.destructiveHint is True
    assert hints.idempotentHint is False and hints.openWorldHint is False
