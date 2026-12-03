"""Structural and behavioural guards for the consolidated servers (CONS-01, CONS-02)."""

import ast
import asyncio
import json
from pathlib import Path
from typing import Any, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.support.tool_surface import _offline_env

SRC = Path(__file__).parents[2] / "src" / "active_directory_mcp"
SERVER = SRC / "server.py"
SERVER_HTTP = SRC / "server_http.py"
HTTP_MOD = "active_directory_mcp.server_http"
STDIO_MOD = "active_directory_mcp.server"


def _tree(path: Path) -> ast.AST:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _called_attr_names(tree: ast.AST) -> List[str]:
    return [
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    ]


def _defined_names(tree: ast.AST) -> List[str]:
    return [
        n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def _all_src_files() -> List[Path]:
    return sorted(SRC.rglob("*.py"))


# ---------------------------------------------------------------- structure


@pytest.mark.parametrize("path", [SERVER, SERVER_HTTP], ids=lambda p: p.name)
def test_no_per_tool_registration_code(path: Path) -> None:
    tree = _tree(path)
    defined = set(_defined_names(tree))
    assert not defined & {"_setup_tools", "_define_tools", "_add_tool"}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                assert not (isinstance(target, ast.Attribute) and target.attr == "tool"), (
                    f"{path.name}:{node.lineno} uses a .tool decorator"
                )
    assert "register_domain_tools" in _called_attr_names(tree) or any(
        isinstance(n, ast.Call) and getattr(n.func, "id", None) == "register_domain_tools"
        for n in ast.walk(tree)
    ), f"{path.name} does not call register_domain_tools"


def test_http_app_called_only_in_http_app_module() -> None:
    offenders = [
        f"{p.name}:{n.lineno}"
        for p in _all_src_files()
        if p.name != "http_app.py"
        for n in ast.walk(_tree(p))
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "http_app"
    ]
    assert not offenders, offenders


def test_server_http_has_no_alternate_serving_paths() -> None:
    source = SERVER_HTTP.read_text(encoding="utf-8")
    for needle in ("run_http_async", "uvicorn.run(", "self.mcp.run("):
        hits = [
            f"line {i}: {line.strip()}"
            for i, line in enumerate(source.splitlines(), 1)
            if needle in line
        ]
        assert not hits, f"{needle!r} found in server_http.py: {hits}"


def test_uvicorn_config_only_in_server_http() -> None:
    for p in _all_src_files():
        has = "uvicorn.Config(" in p.read_text(encoding="utf-8")
        assert has == (p.name == "server_http.py"), p.name


# ------------------------------------------------------------------ behaviour


def _http_server() -> Any:
    from active_directory_mcp.server_http import ActiveDirectoryMCPHTTPServer

    return ActiveDirectoryMCPHTTPServer()


def test_http_server_registers_45_tools_and_health_route() -> None:
    from active_directory_mcp.http_app import HEALTH_PATH

    with _offline_env(HTTP_MOD):
        server = _http_server()
        names = {t.name for t in asyncio.run(server.mcp.list_tools())}
        assert len(names) == 46 and "health" in names
        app = server.build_app()
        assert HEALTH_PATH in [getattr(r, "path", None) for r in app.routes]


def test_serve_hands_build_http_app_object_to_uvicorn() -> None:
    import active_directory_mcp.server_http as mod

    recorded: List[Any] = []
    built: List[Any] = []
    servers: List[Any] = []
    real_build = mod.build_http_app

    def spy(*args: Any, **kwargs: Any) -> Any:
        app = real_build(*args, **kwargs)
        built.append(app)
        return app

    class FakeServer:
        def __init__(self, config: Any, on_shutdown: Any = None) -> None:
            recorded.append(config)
            servers.append(self)
            self.on_shutdown = on_shutdown
            self.should_exit = False

        async def serve(self, sockets: Optional[List[Any]] = None) -> None:
            return None

    with _offline_env(HTTP_MOD):
        server = _http_server()
        with (
            patch.object(mod, "build_http_app", spy),
            patch.object(mod, "_ShutdownHookServer", FakeServer),
        ):
            asyncio.run(server.serve())
            server.stop()
    assert len(built) == 1 and len(recorded) == 1
    assert recorded[0].app is built[0]
    assert recorded[0].host == server.host and recorded[0].port == server.port
    assert recorded[0].lifespan == "on"
    assert servers[0].on_shutdown == server._disconnect_all


def test_run_awaits_serve_once_and_disconnects() -> None:
    with _offline_env(HTTP_MOD):
        server = _http_server()
        server.serve = AsyncMock()
        server._disconnect_all = MagicMock()
        server.run()
        server.serve.assert_awaited_once()
        server._disconnect_all.assert_called_once()


def test_run_exits_nonzero_and_disconnects_when_serve_fails() -> None:
    with _offline_env(HTTP_MOD):
        server = _http_server()
        server.serve = AsyncMock(side_effect=RuntimeError("boom"))
        server._disconnect_all = MagicMock()
        server.logger = MagicMock()
        with pytest.raises(SystemExit) as exc:
            server.run()
        assert exc.value.code == 1
        server._disconnect_all.assert_called_once()
        assert server.logger.error.called


def test_stdio_registers_once_with_45_tools_and_error_shape() -> None:
    import mcp.types as types

    import active_directory_mcp.server as mod

    with _offline_env(STDIO_MOD):
        with patch.object(mod, "register_domain_tools", wraps=mod.register_domain_tools) as spy:
            server = mod.ActiveDirectoryMCPServer()
        spy.assert_called_once()
        assert len(server._tools) == 46

        handler = server.mcp.request_handlers[types.CallToolRequest]
        req = types.CallToolRequest(
            method="tools/call",
            params=types.CallToolRequestParams(name="no_such_tool", arguments={}),
        )
        result = asyncio.run(handler(req))
        text = result.root.content[0].text
        assert json.loads(text) == {"error": "Unknown tool: no_such_tool"}


def test_stdio_handler_exception_returns_error_json() -> None:
    import mcp.types as types

    import active_directory_mcp.server as mod

    with _offline_env(STDIO_MOD):
        server = mod.ActiveDirectoryMCPServer()
        server.user_tools.get_user = MagicMock(side_effect=RuntimeError("kaboom"))
        handler = server.mcp.request_handlers[types.CallToolRequest]
        req = types.CallToolRequest(
            method="tools/call",
            params=types.CallToolRequestParams(name="get_user", arguments={"username": "x"}),
        )
        result = asyncio.run(handler(req))
        assert json.loads(result.root.content[0].text) == {"error": "kaboom"}


@pytest.mark.parametrize(
    ("tests_passed", "extras"),
    [
        (None, {"tests_passed": None}),
        (True, {"tests_passed": True}),
        (False, {"tests_passed": False, "status": "degraded"}),
    ],
)
def test_stdio_health_extras_change_status_only_on_failed_startup_tests(
    tests_passed: bool | None, extras: dict[str, object]
) -> None:
    import active_directory_mcp.server as mod

    with _offline_env(STDIO_MOD):
        server = mod.ActiveDirectoryMCPServer()
        server._tests_passed = tests_passed
        assert server._health_extras() == extras


# ------------------------------------------------------------ SEC-02 wiring


def test_http_server_without_credential_fails_before_ldap() -> None:
    import os

    from active_directory_mcp.auth import HTTPAuthConfigError

    with _offline_env(HTTP_MOD):
        os.environ.pop("AD_MCP_HTTP_API_KEY", None)
        with patch(f"{HTTP_MOD}.LDAPManager") as manager:
            with pytest.raises(HTTPAuthConfigError):
                _http_server()
            manager.assert_not_called()


def test_http_server_with_key_rejects_unauthenticated_mcp_request() -> None:
    from starlette.testclient import TestClient

    with _offline_env(HTTP_MOD):
        server = _http_server()
        app = server.build_app()
        with TestClient(app) as client:
            resp = client.post(server.path, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert resp.status_code == 401
            assert client.get("/health").status_code == 200


def test_http_server_auth_opt_out_serves_unauthenticated(
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os

    from starlette.testclient import TestClient

    import active_directory_mcp.server_http as mod

    real_load = mod.load_server_config

    def load(path: Optional[str] = None) -> Any:
        config = real_load(path)
        config.security.http_auth.required = False
        return config

    caplog.set_level(logging.WARNING)
    with _offline_env(HTTP_MOD):
        os.environ.pop("AD_MCP_HTTP_API_KEY", None)
        with patch.object(mod, "load_server_config", load):
            server = _http_server()
        assert "DISABLED" in caplog.text
        with TestClient(server.build_app()) as client:
            assert client.get("/health").status_code == 200
            assert client.post(server.path, json={}).status_code != 401


def _call(server: Any, name: str, args: dict) -> dict:
    import fastmcp

    async def go() -> dict:
        async with fastmcp.Client(server.mcp) as client:
            result = await client.call_tool(name, args, raise_on_error=False)
            return json.loads(result.content[0].text)

    return asyncio.run(go())


CREATE_ARGS = {
    "username": "u1",
    "password": "Str0ng-Passw0rd!x",
    "first_name": "A",
    "last_name": "B",
}


def test_http_default_policy_blocks_writes_and_allow_writes_passes() -> None:
    import active_directory_mcp.server_http as mod

    with _offline_env(HTTP_MOD):
        server = _http_server()
        assert _call(server, "create_user", CREATE_ARGS)["error_code"] == "write_blocked"

    real_load = mod.load_server_config

    def load(path: Optional[str] = None) -> Any:
        config = real_load(path)
        config.security.allow_writes = True
        return config

    with _offline_env(HTTP_MOD):
        with patch.object(mod, "load_server_config", load):
            server = _http_server()
        server.user_tools.create_user = MagicMock(return_value={"success": True})
        result = _call(server, "create_user", CREATE_ARGS)
        assert result.get("error_code") != "write_blocked"


def test_stdio_server_does_not_import_auth() -> None:
    import subprocess
    import sys

    code = (
        "import sys, active_directory_mcp.server; "
        "sys.exit(1 if 'active_directory_mcp.auth' in sys.modules else 0)"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=SRC.parents[1], capture_output=True)
    assert proc.returncode == 0, proc.stderr.decode()[-500:]
