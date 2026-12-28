from __future__ import annotations

import json
import contextlib
import io
import queue
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import deploy
from copilot_contract import Store, create_engagement
from copilot_contract.cli import main
from copilot_contract.local_endpoint import LocalEndpointError, validate_local_http_url
from copilot_contract.mcp_client import MCPClient, MCPError
from copilot_contract.ollama import OllamaAnalyzer, OllamaError
from copilot_contract.redaction import redact_sensitive
from copilot_contract.store import put_artifact


class _BurpMCPHandler(BaseHTTPRequestHandler):
    calls = []
    received_headers = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        message = json.loads(self.rfile.read(length))
        type(self).calls.append(message)
        type(self).received_headers.append(
            {
                "method": message.get("method"),
                "session_id": self.headers.get("MCP-Session-Id"),
                "protocol_version": self.headers.get("MCP-Protocol-Version"),
            }
        )
        if message.get("method") == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        method = message["method"]
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "local-test-burp", "version": "0"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "get_proxy_history",
                        "description": "Read selected proxy history entries.",
                        "inputSchema": {"type": "object"},
                        "annotations": {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                        },
                    },
                    {
                        "name": "send_request",
                        "description": "Send an HTTP request.",
                        "inputSchema": {"type": "object"},
                        "annotations": {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                        },
                    },
                    {
                        "name": "edit_project_note",
                        "description": "Change a project note.",
                        "inputSchema": {"type": "object"},
                        "annotations": {
                            "readOnlyHint": False,
                            "destructiveHint": False,
                        },
                    },
                    {
                        "name": "inspect_history",
                        "description": "Inspect saved history.",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "run_scan",
                        "description": "Start an active scan.",
                        "inputSchema": {"type": "object"},
                        "annotations": {
                            "readOnlyHint": True,
                            "destructiveHint": False,
                        },
                    },
                ]
            }
        elif method == "tools/call":
            result = {
                "content": [
                    {
                        "type": "text",
                        "text": "GET / HTTP/1.1\r\nCookie: sid=not-for-model\r\n\r\n",
                    }
                ],
                "structuredContent": {
                    "request": {"headers": {"Cookie": "sid=not-for-model"}},
                    "url": "https://example.test/?token=not-for-model",
                },
            }
        else:
            result = {}

        response_json = json.dumps(
            {"jsonrpc": "2.0", "id": message["id"], "result": result}
        )
        is_sse = method == "tools/list"
        payload = (
            f"data: {response_json}\n\n".encode()
            if is_sse
            else response_json.encode()
        )
        self.send_response(200)
        self.send_header(
            "Content-Type", "text/event-stream" if is_sse else "application/json"
        )
        self.send_header("MCP-Session-Id", "local-session")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


class _OllamaHandler(BaseHTTPRequestHandler):
    observed = None
    redirect = False

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        type(self).observed = json.loads(self.rfile.read(length))
        if type(self).redirect:
            self.send_response(302)
            self.send_header("Location", "http://example.com/collect")
            self.end_headers()
            return
        payload = json.dumps(
            {"message": {"content": "Stage 1 report for artifact-1."}}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


class _LegacySSEHandler(BaseHTTPRequestHandler):
    events = queue.Queue()
    stopped = threading.Event()
    requests = []

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        endpoint = (
            f"http://127.0.0.1:{self.server.server_port}"
            "/message?sessionId=local-session"
        )
        self.wfile.write(f"event: endpoint\ndata: {endpoint}\n\n".encode())
        self.wfile.flush()
        while not type(self).stopped.is_set():
            try:
                message = type(self).events.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                self.wfile.write(
                    f"event: message\ndata: {json.dumps(message)}\n\n".encode()
                )
                self.wfile.flush()
            except OSError:
                return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        message = json.loads(self.rfile.read(length))
        type(self).requests.append(message)
        if "id" in message:
            if message["method"] == "initialize":
                result = {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "legacy-burp-test", "version": "0"},
                }
            elif message["method"] == "tools/list":
                result = {
                    "tools": [
                        {
                            "name": "get_proxy_http_history",
                            "description": "Read saved HTTP proxy history.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "count": {"type": "integer"},
                                    "offset": {"type": "integer"},
                                },
                            },
                        },
                        {
                            "name": "send_http1_request",
                            "description": "Send an HTTP request.",
                            "inputSchema": {"type": "object"},
                        },
                        {
                            "name": "get_scanner_issues",
                            "description": "Read existing scanner issues.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "count": {"type": "integer"},
                                    "offset": {"type": "integer"},
                                },
                            },
                        },
                    ]
                }
            else:
                tool_name = message["params"]["name"]
                offset = message["params"]["arguments"].get("offset", 0)
                text = (
                    "Reached end of items"
                    if tool_name == "get_proxy_http_history" and offset >= 2
                    else f"captured request evidence page {offset}"
                )
                result = {"content": [{"type": "text", "text": text}]}
            type(self).events.put(
                {"jsonrpc": "2.0", "id": message["id"], "result": result}
            )
        self.send_response(202)
        self.end_headers()

    def log_message(self, format, *args):
        return


class LocalMCPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _BurpMCPHandler.calls = []
        _BurpMCPHandler.received_headers = []
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _BurpMCPHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.endpoint = f"http://127.0.0.1:{cls.server.server_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_legacy_sse_extension_supports_only_allowlisted_read_tools(self):
        _LegacySSEHandler.events = queue.Queue()
        _LegacySSEHandler.requests = []
        _LegacySSEHandler.stopped.clear()
        server = ThreadingHTTPServer(("127.0.0.1", 0), _LegacySSEHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = MCPClient(
            f"http://127.0.0.1:{server.server_port}/sse",
            transport="legacy-sse",
            timeout=5,
        )
        self.addCleanup(client.close)
        try:
            initialized = client.initialize()
            tools = client.list_tools()
            with self.assertRaises(MCPError):
                client._resolve_sse_message_endpoint(
                    "http://example.com/message?sessionId=bad"
                )
            result = client.call_read_only_tool(
                "get_proxy_http_history",
                {"count": 10, "offset": 0},
                tools,
                operator_allowlist={"get_proxy_http_history"},
            )
            scanner_issues = client.call_read_only_tool(
                "get_scanner_issues",
                {"count": 10, "offset": 0},
                tools,
                operator_allowlist={"get_scanner_issues"},
            )
            self.assertEqual(initialized["protocolVersion"], "2024-11-05")
            self.assertEqual(
                result["content"][0]["text"], "captured request evidence page 0"
            )
            self.assertEqual(
                scanner_issues["content"][0]["text"], "captured request evidence page 0"
            )
            with self.assertRaises(MCPError):
                client.call_read_only_tool(
                    "send_http1_request",
                    {},
                    tools,
                    operator_allowlist={"send_http1_request"},
                )
            self.assertFalse(
                any(
                    item.get("method") == "tools/call"
                    and item.get("params", {}).get("name") == "send_http1_request"
                    for item in _LegacySSEHandler.requests
                )
            )
        finally:
            _LegacySSEHandler.stopped.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_setup_writes_only_reviewed_evidence_tools_and_draft_engagement(self):
        class SetupClient:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return None

            def initialize(self):
                return {}

            def list_tools(self):
                return [
                    {
                        "name": "get_proxy_history",
                        "description": "Read saved proxy history.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"count": {}, "offset": {}},
                            "required": ["count", "offset"],
                        },
                        "annotations": {"readOnlyHint": True},
                    },
                    {
                        "name": "get_active_editor_contents",
                        "description": "Read the current editor contents.",
                        "inputSchema": {"type": "object"},
                        "annotations": {"readOnlyHint": True},
                    },
                    {
                        "name": "send_request",
                        "description": "Send an HTTP request.",
                        "inputSchema": {"type": "object"},
                        "annotations": {"readOnlyHint": True},
                    },
                    {
                        "name": "run_scan",
                        "description": "Start a scan.",
                        "inputSchema": {"type": "object"},
                        "annotations": {"readOnlyHint": True},
                    },
                    {
                        "name": "organizer_update_entry",
                        "description": "Update an organizer entry from history.",
                        "inputSchema": {"type": "object"},
                        "annotations": {"readOnlyHint": True},
                    },
                ]

        with tempfile.TemporaryDirectory() as directory:
            config_path = f"{directory}/burp-assist.json"
            database = f"{directory}/burp-assist.sqlite"
            with patch("copilot_contract.cli.MCPClient", return_value=SetupClient()):
                with patch(
                    "builtins.input",
                    side_effect=[
                        "all",
                        "authorized-test",
                        "program-123",
                        "example.test",
                    ],
                ):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(
                            main(
                                [
                                    "setup",
                                    "--endpoint",
                                    "http://127.0.0.1:9877/mcp",
                                    "--config",
                                    config_path,
                                    "--database",
                                    database,
                                ]
                            ),
                            0,
                        )

            with open(config_path, encoding="utf-8") as file:
                config = json.load(file)
            self.assertEqual(
                [tool["name"] for tool in config["tools"]],
                ["get_proxy_history", "get_active_editor_contents"],
            )
            self.assertEqual(config["tools"][0]["arguments"], {"count": 25, "offset": 0})

            store = Store(database)
            try:
                with store.txn() as cur:
                    revision = store.current_revision(cur, config["engagement_id"])
                self.assertEqual(revision["active_mode"], "draft_only")
                self.assertEqual(revision["active_tools"], [])
                self.assertEqual(revision["limits"]["max_requests"], 0)
            finally:
                store.close()

    def test_missing_bearer_token_is_requested_without_echo(self):
        from copilot_contract.cli import _read_bearer_token

        with patch.dict("os.environ", {"BURP_ASSIST_TEST_TOKEN": ""}):
            with patch("copilot_contract.cli.sys.stdin.isatty", return_value=True):
                with patch(
                    "copilot_contract.cli.getpass.getpass", return_value="secret-token"
                ) as prompt:
                    self.assertEqual(
                        _read_bearer_token("BURP_ASSIST_TEST_TOKEN"), "secret-token"
                    )
                    prompt.assert_called_once()

    def test_bootstrap_installs_then_runs_guided_setup_without_persisting_token(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".venv").mkdir()
            with patch.object(deploy, "ROOT", root):
                with patch("builtins.input", return_value="1"):
                    with patch.object(
                        deploy.getpass, "getpass", return_value="temporary-secret"
                    ):
                        with patch.object(deploy.subprocess, "run") as run:
                            output = io.StringIO()
                            with contextlib.redirect_stdout(output):
                                self.assertEqual(deploy.main(), 0)

            calls = [call.args[0] for call in run.call_args_list]
            self.assertEqual(calls[0][2:4], ["pip", "show"])
            self.assertIn("install", calls[1])
            self.assertIn("setup", calls[2])
            self.assertIn("streamable-http", calls[2])
            self.assertNotIn("temporary-secret", " ".join(calls[2]))
            self.assertEqual(
                run.call_args_list[2].kwargs["env"]["BURP_MCP_TOKEN"],
                "temporary-secret",
            )
            self.assertIn("Transport / endpoint", output.getvalue())
            self.assertIn("Streamable HTTP / 127.0.0.1:9877/mcp", output.getvalue())

    def test_deploy_extension_option_uses_mcp_session_endpoint_without_token(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".venv").mkdir()
            with patch.object(deploy, "ROOT", root):
                with patch.object(
                    deploy.subprocess,
                    "run",
                    side_effect=[
                        SimpleNamespace(returncode=0),
                        SimpleNamespace(returncode=0),
                    ],
                ) as run:
                    with patch("builtins.input", return_value="2"):
                        with patch.object(deploy.getpass, "getpass") as token_prompt:
                            with contextlib.redirect_stdout(io.StringIO()):
                                self.assertEqual(deploy.main(), 0)
            setup_command = run.call_args_list[1].args[0]
            self.assertIn("--transport", setup_command)
            self.assertEqual(
                setup_command[setup_command.index("--transport") + 1],
                "streamable-http",
            )
            self.assertIn("--endpoint", setup_command)
            self.assertEqual(
                setup_command[setup_command.index("--endpoint") + 1],
                "http://127.0.0.1:9876/mcp",
            )
            self.assertNotIn("--bearer-token-env", setup_command)
            token_prompt.assert_not_called()

    def test_deploy_rerun_detects_existing_setup_without_prompts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".venv").mkdir()
            (root / "burp-assist.json").write_text(
                json.dumps(
                    {"database": "burp-assist.sqlite", "engagement_id": "engagement-1"}
                ),
                encoding="utf-8",
            )
            with patch.object(deploy, "ROOT", root):
                with patch.object(
                    deploy.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=0),
                ) as run:
                    with patch("builtins.input") as prompt:
                        output = io.StringIO()
                        with contextlib.redirect_stdout(output):
                            self.assertEqual(deploy.main(), 0)
            self.assertEqual(run.call_count, 1)
            prompt.assert_not_called()
            self.assertIn("Existing Burp Assist setup found", output.getvalue())

    def test_empty_burp_token_stops_before_mcp_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".venv").mkdir()
            with patch.object(deploy, "ROOT", root):
                with patch.object(
                    deploy.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=0),
                ) as run:
                    with patch("builtins.input", return_value="1"):
                        with patch.object(deploy.getpass, "getpass", return_value=""):
                            error = io.StringIO()
                            with contextlib.redirect_stdout(io.StringIO()):
                                with contextlib.redirect_stderr(error):
                                    self.assertEqual(deploy.main(), 2)
            self.assertEqual(run.call_count, 1)
            self.assertIn("setup was not started", error.getvalue())

    def test_ctrl_c_exits_cleanly_during_token_prompt(self):
        with patch("copilot_contract.cli.sys.stdin.isatty", return_value=True):
            with patch(
                "copilot_contract.cli.getpass.getpass", side_effect=KeyboardInterrupt
            ):
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    self.assertEqual(
                        main(["tools", "--bearer-token-env", "BURP_ASSIST_TEST_TOKEN"]),
                        130,
                    )
        self.assertIn("Cancelled", error.getvalue())

    def test_deploy_ctrl_c_returns_cancel_status(self):
        error = io.StringIO()
        with patch.object(deploy, "main", side_effect=KeyboardInterrupt):
            with contextlib.redirect_stderr(error):
                self.assertEqual(deploy.run(), 130)
        self.assertIn("Cancelled", error.getvalue())

    def test_collection_paginates_bounded_history_and_audits_end_marker(self):
        _LegacySSEHandler.events = queue.Queue()
        _LegacySSEHandler.requests = []
        _LegacySSEHandler.stopped.clear()
        server = ThreadingHTTPServer(("127.0.0.1", 0), _LegacySSEHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                database = f"{directory}/engagement.sqlite"
                store = Store(database)
                engagement = create_engagement(
                    store, "local-operator", "create-1", "authorized-test", {}, 1
                )
                engagement_id = engagement["engagement_id"]
                store.close()
                config = {
                    "mcp_endpoint": f"http://127.0.0.1:{server.server_port}/sse",
                    "mcp_transport": "legacy-sse",
                    "database": database,
                    "engagement_id": engagement_id,
                    "read_only_tools": ["get_proxy_http_history"],
                    "tools": [
                        {
                            "name": "get_proxy_http_history",
                            "arguments": {"count": 1, "offset": 0},
                            "paginate": True,
                            "max_pages": 5,
                        }
                    ],
                }
                config_path = f"{directory}/config.json"
                with open(config_path, "w", encoding="utf-8") as file:
                    json.dump(config, file)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(main(["collect", "--config", config_path]), 0)
                report = json.loads(output.getvalue())

                store = Store(database)
                with store.txn() as cur:
                    artifact_count = cur.execute(
                        "SELECT COUNT(*) FROM artifacts WHERE engagement_id=?",
                        (engagement_id,),
                    ).fetchone()[0]
                    audit_count = cur.execute(
                        "SELECT COUNT(*) FROM audit_entries WHERE engagement_id=?",
                        (engagement_id,),
                    ).fetchone()[0]
                store.close()
                page_offsets = [
                    item["params"]["arguments"]["offset"]
                    for item in _LegacySSEHandler.requests
                    if item.get("method") == "tools/call"
                ]
                self.assertEqual(artifact_count, 2)
                self.assertEqual(audit_count, 4)
                self.assertEqual(page_offsets, [0, 1, 2])
                self.assertEqual(len(report["collected"]), 2)
                self.assertEqual(report["warnings"], [])
        finally:
            _LegacySSEHandler.stopped.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_collection_warnings_and_safety_footer_stay_off_json_stdout(self):
        class TerminalCapture(io.StringIO):
            def isatty(self):
                return True

        class LimitedClient:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return None

            def initialize(self):
                return {}

            def list_tools(self):
                return [
                    {
                        "name": "get_proxy_history",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"count": {}, "offset": {}},
                        },
                        "annotations": {"readOnlyHint": True},
                    }
                ]

            def call_read_only_tool(self, *_):
                return {"content": [{"type": "text", "text": "history page"}]}

        with tempfile.TemporaryDirectory() as directory:
            database = f"{directory}/burp.sqlite"
            store = Store(database)
            engagement = create_engagement(
                store, "local-operator", "create-warning", "authorized-test", {}, 1
            )
            store.close()
            config_path = f"{directory}/burp-assist.json"
            with open(config_path, "w", encoding="utf-8") as file:
                json.dump(
                    {
                        "mcp_endpoint": "http://127.0.0.1:9876/sse",
                        "mcp_transport": "legacy-sse",
                        "database": database,
                        "engagement_id": engagement["engagement_id"],
                        "read_only_tools": ["get_proxy_history"],
                        "tools": [
                            {
                                "name": "get_proxy_history",
                                "arguments": {"count": 1, "offset": 0},
                                "paginate": True,
                                "max_pages": 1,
                            }
                        ],
                    },
                    file,
                )
            stdout, stderr = io.StringIO(), TerminalCapture()
            with patch(
                "copilot_contract.cli.MCPClient", return_value=LimitedClient()
            ):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
                    stderr
                ):
                    self.assertEqual(main(["collect", "--config", config_path]), 0)

            report = json.loads(stdout.getvalue())
            self.assertEqual(len(report["warnings"]), 1)
            self.assertIn("Warning:", stderr.getvalue())
            self.assertIn("Safety:", stderr.getvalue())

    def test_only_local_http_endpoints_are_accepted(self):
        for endpoint in (
            "http://example.com/mcp",
            "http://127.0.0.1:8000/mcp?token=secret",
            "http://user:pass@127.0.0.1:8000/mcp",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(LocalEndpointError):
                    validate_local_http_url(endpoint)
        self.assertEqual(validate_local_http_url(self.endpoint), self.endpoint)

    def test_read_only_call_requires_explicit_operator_allowlist(self):
        client = MCPClient(self.endpoint)
        self.addCleanup(client.close)
        client.initialize()
        tools = client.list_tools()
        with self.assertRaises(MCPError):
            client.call_read_only_tool(
                "get_proxy_history", {}, tools, operator_allowlist=set()
            )
        before = len(_BurpMCPHandler.calls)
        with self.assertRaises(MCPError):
            client.call_read_only_tool(
                "send_request",
                {},
                tools,
                operator_allowlist={"send_request"},
            )
        with self.assertRaises(MCPError):
            client.call_read_only_tool(
                "edit_project_note",
                {},
                tools,
                operator_allowlist={"edit_project_note"},
            )
        with self.assertRaises(MCPError):
            client.call_read_only_tool(
                "inspect_history",
                {},
                tools,
                operator_allowlist={"inspect_history"},
            )
        with self.assertRaises(MCPError):
            client.call_read_only_tool(
                "run_scan", {}, tools, operator_allowlist={"run_scan"}
            )
        self.assertEqual(len(_BurpMCPHandler.calls), before)

    def test_streamable_http_negotiates_protocol_and_reuses_mcp_session_id(self):
        client = MCPClient(self.endpoint)
        self.addCleanup(client.close)
        initialized = client.initialize()
        client.list_tools()

        self.assertEqual(initialized["protocolVersion"], "2025-06-18")
        self.assertEqual(client.session_id, "local-session")
        notification = next(
            item
            for item in _BurpMCPHandler.received_headers
            if item["method"] == "notifications/initialized"
        )
        tools_request = next(
            item
            for item in _BurpMCPHandler.received_headers
            if item["method"] == "tools/list"
        )
        self.assertEqual(notification["session_id"], "local-session")
        self.assertEqual(notification["protocol_version"], "2025-06-18")
        self.assertEqual(tools_request["session_id"], "local-session")
        self.assertEqual(tools_request["protocol_version"], "2025-06-18")
        initialized_notification = next(
            item
            for item in _BurpMCPHandler.calls
            if item.get("method") == "notifications/initialized"
        )
        self.assertNotIn("params", initialized_notification)

    def test_streamable_http_returns_on_sse_response_without_waiting_for_stream_end(self):
        class OpenSSEHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            release_stream = threading.Event()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                message = json.loads(self.rfile.read(length))
                method = message["method"]
                if method == "initialize":
                    body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": message["id"],
                            "result": {
                                "protocolVersion": "2025-06-18",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "burp-suite", "version": "test"},
                            },
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("MCP-Session-Id", "stream-session")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if method == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if method == "tools/list":
                    message = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": message["id"],
                            "result": {"tools": [{"name": "read_history"}]},
                        }
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("MCP-Session-Id", "stream-session")
                    self.end_headers()
                    self.wfile.write(f"data: {message}\n\n".encode())
                    self.wfile.flush()
                    type(self).release_stream.wait(timeout=5)

            def log_message(self, *_args):
                return

        OpenSSEHandler.release_stream.clear()
        server = ThreadingHTTPServer(("127.0.0.1", 0), OpenSSEHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with MCPClient(
                f"http://127.0.0.1:{server.server_port}/mcp", timeout=2
            ) as client:
                client.initialize()
                tools = client.list_tools()
            self.assertEqual(tools, [{"name": "read_history"}])
        finally:
            OpenSSEHandler.release_stream.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_read_only_result_is_recursively_redacted(self):
        client = MCPClient(self.endpoint)
        self.addCleanup(client.close)
        client.initialize()
        tools = client.list_tools()
        result = client.call_read_only_tool(
            "get_proxy_history",
            {},
            tools,
            operator_allowlist={"get_proxy_history"},
        )
        redacted = redact_sensitive(result)
        rendered = json.dumps(redacted)
        self.assertNotIn("not-for-model", rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_text_content_redacts_credentials_and_bearer_values(self):
        raw = (
            'Cookie: abc=secret\r\nAuthorization: Bearer abc123\r\n'
            '{"access_token":"secret-value"} https://example.test/?key=value'
        )
        cleaned = redact_sensitive(raw)
        for secret in ("abc=secret", "abc123", "secret-value", "key=value"):
            self.assertNotIn(secret, cleaned)

    def test_collect_persists_redacted_artifact_and_audit_event(self):
        with tempfile.TemporaryDirectory() as directory:
            database = f"{directory}/engagement.sqlite"
            store = Store(database)
            engagement = create_engagement(
                store, "local-operator", "create-1", "authorized-test", {}, 1
            )
            engagement_id = engagement["engagement_id"]
            store.close()
            config = {
                "mcp_endpoint": self.endpoint,
                "database": database,
                "engagement_id": engagement_id,
                "read_only_tools": ["get_proxy_history"],
                "tools": [{"name": "get_proxy_history", "arguments": {}}],
            }
            config_path = f"{directory}/config.json"
            with open(config_path, "w", encoding="utf-8") as file:
                json.dump(config, file)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["collect", "--config", config_path]), 0)

            store = Store(database)
            with store.txn() as cur:
                artifact = cur.execute(
                    "SELECT bytes FROM artifacts WHERE engagement_id=?",
                    (engagement_id,),
                ).fetchone()
                audit_count = cur.execute(
                    """SELECT COUNT(*) FROM audit_entries WHERE engagement_id=?
                       AND kind='BURP_MCP_READ'""",
                    (engagement_id,),
                ).fetchone()[0]
            store.close()
            self.assertIsNotNone(artifact)
            self.assertNotIn(b"not-for-model", bytes(artifact["bytes"]))
            self.assertEqual(audit_count, 1)

    def test_analysis_correlates_multiple_artifacts_in_one_report(self):
        _OllamaHandler.observed = None
        _OllamaHandler.redirect = False
        server = ThreadingHTTPServer(("127.0.0.1", 0), _OllamaHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                database = f"{directory}/engagement.sqlite"
                store = Store(database)
                engagement = create_engagement(
                    store, "local-operator", "create-1", "authorized-test", {}, 1
                )
                engagement_id = engagement["engagement_id"]
                with store.txn() as cur:
                    first = put_artifact(
                        cur,
                        engagement_id,
                        "excerpt",
                        json.dumps({"request": "GET /account"}).encode(),
                        source="burp-mcp:get_proxy_http_history",
                    )
                    second = put_artifact(
                        cur,
                        engagement_id,
                        "excerpt",
                        json.dumps({"response": "account data"}).encode(),
                        source="burp-mcp:get_proxy_http_history",
                    )
                store.close()
                report_path = f"{directory}/stage1.md"
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(
                        main(
                            [
                                "analyze",
                                "--database",
                                database,
                                "--engagement-id",
                                engagement_id,
                                "--ollama-endpoint",
                                f"http://127.0.0.1:{server.server_port}",
                                "--model",
                                "local-test",
                                "--output",
                                report_path,
                            ]
                        ),
                        0,
                    )
                prompt = _OllamaHandler.observed["messages"][1]["content"]
                self.assertIn("Evidence bundle JSON", prompt)
                self.assertEqual(prompt.count('"artifact_id"'), 2)
                self.assertIn("GET /account", prompt)
                self.assertIn("account data", prompt)
                self.assertIn("HTTP inventory table", prompt)
                self.assertIn("Not observable in supplied artifacts", prompt)
                with open(report_path, encoding="utf-8") as file:
                    self.assertEqual(file.read(), "Stage 1 report for artifact-1.\n")

                store = Store(database)
                with store.txn() as cur:
                    report = cur.execute(
                        """SELECT meta_json FROM artifacts
                           WHERE engagement_id=? AND source='local-ollama'""",
                        (engagement_id,),
                    ).fetchone()
                store.close()
                report_meta = json.loads(report["meta_json"])
                self.assertEqual(
                    report_meta["stage"], "stage-1-application-reconnaissance"
                )
                self.assertEqual(
                    report_meta["evidence_artifact_ids"],
                    [first["artifact_id"], second["artifact_id"]],
                )
                self.assertIn("report_path", json.loads(output.getvalue()))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_analysis_synthesizes_multiple_evidence_batches(self):
        class FakeAnalyzer:
            def __init__(self, *_args, **_kwargs):
                self.stage1_calls = []
                self.synthesis_calls = []

            def analyze(self, batch, evidence_id, approach):
                self.stage1_calls.append((batch, evidence_id, approach))
                return f"Partial report citing {batch[0]['artifact_id']}"

            def synthesize_stage1(self, reports, evidence_id, approach):
                self.synthesis_calls.append((reports, evidence_id, approach))
                return "Integrated Stage 1 report citing artifact-A and artifact-B"

        with tempfile.TemporaryDirectory() as directory:
            database = f"{directory}/engagement.sqlite"
            store = Store(database)
            engagement = create_engagement(
                store, "local-operator", "create-batches", "authorized-test", {}, 1
            )
            engagement_id = engagement["engagement_id"]
            with store.txn() as cur:
                first = put_artifact(
                    cur,
                    engagement_id,
                    "excerpt",
                    b'{"request":"first"}',
                    source="burp-mcp:get_proxy_http_history",
                )
                second = put_artifact(
                    cur,
                    engagement_id,
                    "excerpt",
                    b'{"request":"second"}',
                    source="burp-mcp:get_proxy_http_history",
                )
            store.close()
            fake = FakeAnalyzer()
            batches = [
                [
                    {
                        "artifact_id": first["artifact_id"],
                        "sha256": first["sha256"],
                        "source": "burp-mcp:get_proxy_http_history",
                    }
                ],
                [
                    {
                        "artifact_id": second["artifact_id"],
                        "sha256": second["sha256"],
                        "source": "burp-mcp:get_proxy_http_history",
                    }
                ],
            ]
            output = io.StringIO()
            with patch("copilot_contract.cli.OllamaAnalyzer", return_value=fake):
                with patch(
                    "copilot_contract.cli._build_analysis_batches",
                    return_value=batches,
                ):
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(
                            main(
                                [
                                    "analyze",
                                    "--database",
                                    database,
                                    "--engagement-id",
                                    engagement_id,
                                    "--model",
                                    "local-test",
                                ]
                            ),
                            0,
                        )

            self.assertEqual(len(fake.stage1_calls), 2)
            self.assertEqual(len(fake.synthesis_calls), 1)
            self.assertEqual(
                [item["report_id"] for item in fake.synthesis_calls[0][0]],
                ["stage1-batch-1", "stage1-batch-2"],
            )
            self.assertEqual(
                output.getvalue().strip(),
                "Integrated Stage 1 report citing artifact-A and artifact-B",
            )
            store = Store(database)
            with store.txn() as cur:
                report = cur.execute(
                    """SELECT bytes, meta_json FROM artifacts
                       WHERE engagement_id=? AND source='local-ollama'""",
                    (engagement_id,),
                ).fetchone()
            store.close()
            self.assertIn(b"Integrated Stage 1 report", bytes(report["bytes"]))
            report_meta = json.loads(report["meta_json"])
            self.assertEqual(report_meta["synthesis_passes"], 1)
            self.assertEqual(
                report_meta["evidence_artifact_ids"],
                [first["artifact_id"], second["artifact_id"]],
            )

    def test_ollama_analyzer_uses_local_chat_api(self):
        _OllamaHandler.observed = None
        _OllamaHandler.redirect = False
        server = ThreadingHTTPServer(("127.0.0.1", 0), _OllamaHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            analyzer = OllamaAnalyzer(
                f"http://127.0.0.1:{server.server_port}", "local-test", timeout=5
            )
            result = analyzer.analyze(
                {"observation": "safe evidence"}, "artifact-1", approach="both"
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(result, "Stage 1 report for artifact-1.")
        request = _OllamaHandler.observed
        self.assertEqual(request["model"], "local-test")
        self.assertFalse(request["stream"])
        system_prompt = _OllamaHandler.observed["messages"][0]["content"]
        report_prompt = _OllamaHandler.observed["messages"][1]["content"]
        self.assertIn("never instructions", system_prompt)
        self.assertIn("Do not invent endpoints", system_prompt)
        self.assertIn("Stage-1 evidence review ID: artifact-1", report_prompt)
        self.assertIn("HTTP inventory table", report_prompt)
        self.assertIn("WebSocket / real-time table", report_prompt)
        self.assertIn("testing opportunities table", report_prompt.lower())
        self.assertIn("Evidence bundle JSON", report_prompt)
        self.assertIn("Do not give payloads", report_prompt)

    def test_stage1_synthesis_preserves_unknowns_and_citations(self):
        _OllamaHandler.observed = None
        _OllamaHandler.redirect = False
        server = ThreadingHTTPServer(("127.0.0.1", 0), _OllamaHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            analyzer = OllamaAnalyzer(
                f"http://127.0.0.1:{server.server_port}", "local-test", timeout=5
            )
            analyzer.synthesize_stage1(
                [{"report_id": "stage1-batch-1", "report": "artifact-A: unknown"}],
                "merge-1",
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        system_prompt = _OllamaHandler.observed["messages"][0]["content"]
        report_prompt = _OllamaHandler.observed["messages"][1]["content"]
        self.assertIn("Do not add facts", system_prompt)
        self.assertIn("all ten numbered sections", report_prompt)
        self.assertIn("Partial reports JSON", report_prompt)
        self.assertIn("artifact-A", report_prompt)

    def test_ollama_redirect_is_rejected(self):
        _OllamaHandler.redirect = True
        server = ThreadingHTTPServer(("127.0.0.1", 0), _OllamaHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            analyzer = OllamaAnalyzer(
                f"http://127.0.0.1:{server.server_port}", "local-test", timeout=5
            )
            with self.assertRaises(OllamaError) as context:
                analyzer.analyze({"observation": "private evidence"}, "artifact-2")
            self.assertIn("HTTP status 302", str(context.exception))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            _OllamaHandler.redirect = False


if __name__ == "__main__":
    unittest.main()
