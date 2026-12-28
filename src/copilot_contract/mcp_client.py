from __future__ import annotations

import json
import os
import queue
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlsplit

from .local_endpoint import validate_local_http_url

PROTOCOL_VERSION = "2025-06-18"
LEGACY_SSE_PROTOCOL_VERSION = "2024-11-05"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_REQUEST_BYTES = 2 * 1024 * 1024
_DENY_TOOL_PARTS = re.compile(
    r"(?:^|[._/-])(?:send|submit|start|run|execute|replay|attack|exploit|"
    r"intruder|active|crawl|spider|scan|scanner|fuzz|probe)(?:$|[._/-])",
    re.IGNORECASE,
)
_KNOWN_READ_ONLY_BURP_TOOLS = {
    "get_proxy_http_history",
    "get_proxy_http_history_regex",
    "get_proxy_websocket_history",
    "get_proxy_websocket_history_regex",
    "get_organizer_items",
    "get_organizer_items_regex",
    "get_scanner_issues",
    "get_active_editor_contents",
}


class MCPError(RuntimeError):
    pass


def is_read_only_tool(
    tool: dict[str, Any], operator_allowlist: set[str] | None = None
) -> bool:
    name = tool.get("name", "")
    annotations = tool.get("annotations")
    if not isinstance(name, str):
        return False
    if operator_allowlist is None or name not in operator_allowlist:
        return False
    known_read_only = name in _KNOWN_READ_ONLY_BURP_TOOLS
    if _DENY_TOOL_PARTS.search(name) and not known_read_only:
        return False
    if isinstance(annotations, dict):
        if (
            "readOnlyHint" in annotations
            and annotations["readOnlyHint"] is not True
        ):
            return False
        if (
            "destructiveHint" in annotations
            and annotations["destructiveHint"] is not False
        ):
            return False
        if "readOnlyHint" not in annotations and not known_read_only:
            return False
    elif not known_read_only:
        return False
    return True


class MCPClient:
    """Local-only MCP client for Streamable HTTP and legacy SSE transports."""

    def __init__(
        self,
        endpoint: str,
        *,
        bearer_token: str | None = None,
        timeout: float = 20,
        transport: str = "streamable-http",
    ):
        self.endpoint = validate_local_http_url(endpoint)
        if not isinstance(transport, str) or transport not in {
            "streamable-http",
            "legacy-sse",
        }:
            raise ValueError("MCP transport must be streamable-http or legacy-sse")
        self.transport = transport
        self.timeout = timeout
        self.session_id: str | None = None
        self._request_id = 0
        self._initialized = False
        self._protocol_version = (
            LEGACY_SSE_PROTOCOL_VERSION
            if transport == "legacy-sse"
            else PROTOCOL_VERSION
        )
        self._sse_events: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=256)
        self._sse_response = None
        self._sse_thread: threading.Thread | None = None
        self._sse_stop = threading.Event()
        self._sse_message_endpoint: str | None = None
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._headers = headers
        # Do not let environment-configured proxies route local MCP traffic elsewhere.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )

    def __enter__(self) -> MCPClient:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    @staticmethod
    def _decode_response(body: bytes, content_type: str) -> dict[str, Any] | None:
        if not body:
            return None
        if len(body) > MAX_RESPONSE_BYTES:
            raise MCPError("MCP response exceeded the configured size limit")
        if "text/event-stream" in content_type.lower():
            messages = []
            data_lines = []
            for line in body.decode("utf-8", errors="strict").splitlines():
                if line == "":
                    if data_lines:
                        messages.append("\n".join(data_lines))
                        data_lines = []
                elif line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())
            if data_lines:
                messages.append("\n".join(data_lines))
            for message in reversed(messages):
                try:
                    decoded = json.loads(message)
                except json.JSONDecodeError:
                    continue
                if isinstance(decoded, dict) and (
                    "result" in decoded or "error" in decoded
                ):
                    return decoded
            raise MCPError("MCP event stream contained no JSON-RPC response")
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MCPError("MCP returned an invalid JSON response") from exc
        if not isinstance(decoded, dict):
            raise MCPError("MCP JSON-RPC response must be an object")
        return decoded

    def _decode_streamable_sse(
        self, response, request_id: int | None
    ) -> dict[str, Any] | None:
        if request_id is None:
            raise MCPError("MCP event stream response has no matching request ID")
        data_lines: list[str] = []
        event_size = 0
        while True:
            line = response.readline(MAX_RESPONSE_BYTES + 1)
            if len(line) > MAX_RESPONSE_BYTES:
                raise MCPError("MCP event stream line exceeded the size limit")
            if not line:
                if data_lines:
                    event_data = "\n".join(data_lines)
                else:
                    raise MCPError("MCP event stream closed before its response")
            else:
                decoded_line = line.decode("utf-8", errors="strict").rstrip("\r\n")
                if decoded_line.startswith(":"):
                    continue
                if decoded_line.startswith("data:"):
                    event_data = decoded_line[5:].lstrip()
                    event_size += len(event_data.encode("utf-8"))
                    if event_size > MAX_RESPONSE_BYTES:
                        raise MCPError("MCP event exceeded the response size limit")
                    data_lines.append(event_data)
                    continue
                if decoded_line != "":
                    continue
                event_data = "\n".join(data_lines)

            if event_data:
                try:
                    message = json.loads(event_data)
                except json.JSONDecodeError:
                    message = None
                if (
                    isinstance(message, dict)
                    and message.get("id") == request_id
                    and ("result" in message or "error" in message)
                ):
                    return message
            data_lines = []
            event_size = 0
            if not line:
                raise MCPError("MCP event stream closed before its response")

    def _post(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        if self.transport == "legacy-sse":
            return self._post_sse(payload)
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise MCPError("MCP request exceeded the configured size limit")
        headers = dict(self._headers)
        if self.session_id:
            headers["MCP-Session-Id"] = self.session_id
        if self._initialized:
            headers["MCP-Protocol-Version"] = self._protocol_version
        request = urllib.request.Request(
            self.endpoint, data=body, headers=headers, method="POST"
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                self.session_id = response.headers.get(
                    "MCP-Session-Id", self.session_id
                )
                content_type = response.headers.get("Content-Type", "")
                if "text/event-stream" in content_type.lower():
                    return self._decode_streamable_sse(response, payload.get("id"))
                response_body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            method = payload.get("method", "unknown method")
            raise MCPError(
                f"{method}: MCP HTTP request failed with status {exc.code}"
            ) from exc
        except urllib.error.URLError as exc:
            method = payload.get("method", "unknown method")
            raise MCPError(
                f"{method}: could not reach local Burp MCP endpoint: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            method = payload.get("method", "unknown method")
            raise MCPError(
                f"timed out waiting for local Burp MCP response to {method}"
            ) from exc
        if len(response_body) > MAX_RESPONSE_BYTES:
            raise MCPError("MCP response exceeded the configured size limit")
        return self._decode_response(response_body, content_type)

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> Any:
        request_id = self._next_id()
        try:
            response = self._post(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": method,
                    "params": params or {},
                }
            )
        except MCPError as exc:
            if str(exc).startswith(f"{method}:") or f"to {method}" in str(exc):
                raise
            raise MCPError(f"{method}: {exc}") from exc
        if response is None and self.transport == "legacy-sse":
            response = self._wait_sse_response(request_id)
        if response is None:
            raise MCPError(f"MCP returned no response for {method}")
        if response.get("id") != request_id:
            raise MCPError(f"MCP response ID mismatch for {method}")
        if "error" in response:
            error = response["error"]
            message = error.get("message", "unknown MCP error") if isinstance(error, dict) else "unknown MCP error"
            raise MCPError(f"MCP {method} failed: {message}")
        return response.get("result")

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        notification = {"jsonrpc": "2.0", "method": method}
        if params:
            notification["params"] = params
        try:
            self._post(notification)
        except MCPError as exc:
            if str(exc).startswith(f"{method}:") or f"to {method}" in str(exc):
                raise
            raise MCPError(f"{method}: {exc}") from exc

    def initialize(self) -> dict[str, Any]:
        if self.transport == "legacy-sse":
            self._start_legacy_sse()
        result = self._rpc(
            "initialize",
            {
                "protocolVersion": self._protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "copilot-contract-local", "version": "0.1.0"},
            },
        )
        if not isinstance(result, dict):
            raise MCPError("MCP initialize result must be an object")
        protocol_version = result.get("protocolVersion")
        if not isinstance(protocol_version, str) or not protocol_version:
            raise MCPError("MCP initialize result has no protocol version")
        self._protocol_version = protocol_version
        self._initialized = True
        self._notify("notifications/initialized")
        return result

    def _emit_sse_event(self, event: str, data: str) -> None:
        try:
            self._sse_events.put_nowait((event, data))
        except queue.Full as exc:
            self._sse_stop.set()
            raise MCPError("Burp MCP SSE event queue exceeded its size limit") from exc

    def _read_sse_events(self) -> None:
        event_name = "message"
        data_lines: list[str] = []
        data_size = 0
        try:
            while not self._sse_stop.is_set():
                try:
                    line = self._sse_response.readline(MAX_RESPONSE_BYTES + 1)
                except TimeoutError:
                    continue
                if not line:
                    raise MCPError("Burp MCP SSE stream closed")
                if len(line) > MAX_RESPONSE_BYTES:
                    raise MCPError("Burp MCP SSE event exceeded the size limit")
                decoded = line.decode("utf-8", errors="strict").rstrip("\r\n")
                if decoded == "":
                    if data_lines:
                        self._emit_sse_event(event_name, "\n".join(data_lines))
                    event_name = "message"
                    data_lines = []
                    data_size = 0
                elif decoded.startswith(":"):
                    continue
                elif decoded.startswith("event:"):
                    event_name = decoded[6:].strip()
                elif decoded.startswith("data:"):
                    content = decoded[5:].lstrip()
                    data_size += len(content.encode("utf-8"))
                    if data_size > MAX_RESPONSE_BYTES:
                        raise MCPError("Burp MCP SSE event exceeded the size limit")
                    data_lines.append(content)
        except Exception as exc:
            if not self._sse_stop.is_set():
                try:
                    self._emit_sse_event("error", exc)
                except MCPError:
                    pass

    def _start_legacy_sse(self) -> None:
        headers = {"Accept": "text/event-stream"}
        if self._headers.get("Authorization"):
            headers["Authorization"] = self._headers["Authorization"]
        request = urllib.request.Request(self.endpoint, headers=headers, method="GET")
        try:
            self._sse_response = self._opener.open(
                request, timeout=max(self.timeout, 300)
            )
        except urllib.error.HTTPError as exc:
            exc.close()
            raise MCPError(
                f"Burp MCP SSE connection failed with status {exc.code}"
            ) from exc
        except urllib.error.URLError as exc:
            raise MCPError(f"could not reach local Burp MCP SSE endpoint: {exc.reason}") from exc
        except TimeoutError as exc:
            raise MCPError("local Burp MCP SSE endpoint timed out") from exc
        content_type = self._sse_response.headers.get("Content-Type", "")
        if "text/event-stream" not in content_type.lower():
            self._sse_response.close()
            raise MCPError("legacy SSE endpoint did not return text/event-stream")
        self._sse_thread = threading.Thread(
            target=self._read_sse_events,
            name="burp-mcp-sse",
            daemon=True,
        )
        self._sse_thread.start()
        deadline = time.monotonic() + self.timeout
        while True:
            event, data = self._next_sse_event(deadline)
            if event == "endpoint":
                self._sse_message_endpoint = self._resolve_sse_message_endpoint(data)
                return

    def _next_sse_event(self, deadline: float) -> tuple[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MCPError("timed out waiting for a Burp MCP SSE event")
        try:
            event, data = self._sse_events.get(timeout=remaining)
        except queue.Empty as exc:
            raise MCPError("timed out waiting for a Burp MCP SSE event") from exc
        if event == "error":
            raise MCPError(f"Burp MCP SSE stream failed: {data}") from data
        return event, data

    def _resolve_sse_message_endpoint(self, endpoint: str) -> str:
        if not isinstance(endpoint, str) or not endpoint:
            raise MCPError("Burp MCP SSE endpoint event was empty")
        base = urlsplit(self.endpoint)
        target = urlsplit(urljoin(self.endpoint.rstrip("/") + "/", endpoint))
        try:
            base_port = base.port or (443 if base.scheme == "https" else 80)
            target_port = target.port or (443 if target.scheme == "https" else 80)
        except ValueError as exc:
            raise MCPError("Burp MCP SSE message endpoint has an invalid port") from exc
        if (
            target.scheme != base.scheme
            or target.hostname != base.hostname
            or target_port != base_port
            or target.username is not None
            or target.password is not None
            or target.fragment
        ):
            raise MCPError("Burp MCP SSE message endpoint must remain same-origin")
        return target.geturl()

    def _post_sse(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        if self._sse_message_endpoint is None:
            raise MCPError("Burp MCP SSE session is not initialized")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_REQUEST_BYTES:
            raise MCPError("MCP request exceeded the configured size limit")
        headers = dict(self._headers)
        request = urllib.request.Request(
            self._sse_message_endpoint,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                response_body = response.read(MAX_RESPONSE_BYTES + 1)
                content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            exc.close()
            raise MCPError(f"MCP SSE message POST failed with status {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise MCPError(f"could not post to local Burp MCP SSE endpoint: {exc.reason}") from exc
        except TimeoutError as exc:
            raise MCPError("posting to local Burp MCP SSE endpoint timed out") from exc
        if len(response_body) > MAX_RESPONSE_BYTES:
            raise MCPError("MCP response exceeded the configured size limit")
        if response_body:
            return self._decode_response(response_body, content_type)
        return None

    def _wait_sse_response(self, request_id: int) -> dict[str, Any]:
        deadline = time.monotonic() + self.timeout
        while True:
            event, data = self._next_sse_event(deadline)
            if event != "message":
                continue
            try:
                response = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(response, dict) and response.get("id") == request_id:
                return response

    def close(self) -> None:
        self._sse_stop.set()
        if self._sse_response is not None:
            try:
                stream_socket = self._sse_response.fp.raw._sock
                stream_socket.shutdown(socket.SHUT_RDWR)
            except (AttributeError, OSError):
                pass
            self._sse_response.close()
        if self._sse_thread is not None:
            self._sse_thread.join(timeout=0.5)

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor = None
        while True:
            params = {"cursor": cursor} if cursor else {}
            result = self._rpc("tools/list", params)
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                raise MCPError("MCP tools/list returned an invalid result")
            tools.extend(
                tool for tool in result["tools"] if isinstance(tool, dict)
            )
            cursor = result.get("nextCursor")
            if not cursor:
                return tools

    def call_read_only_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        available_tools: list[dict[str, Any]],
        operator_allowlist: set[str],
    ) -> dict[str, Any]:
        tool = next((item for item in available_tools if item.get("name") == name), None)
        if tool is None:
            raise MCPError(f"tool is not advertised by the MCP server: {name}")
        if not is_read_only_tool(tool, operator_allowlist):
            raise MCPError(
                f"refusing {name}: it must be operator-allowlisted, non-destructive, "
                "and annotated with readOnlyHint=true"
            )
        if not isinstance(arguments, dict):
            raise MCPError("tool arguments must be a JSON object")
        result = self._rpc(
            "tools/call", {"name": name, "arguments": arguments}
        )
        if not isinstance(result, dict):
            raise MCPError("MCP tools/call returned an invalid result")
        if result.get("isError"):
            raise MCPError(f"Burp MCP tool reported an error: {name}")
        return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "redirects are not allowed", headers, fp
        )
