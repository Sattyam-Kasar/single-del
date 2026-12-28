from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from . import audit
from .canonical import canonical_json
from .control import add_revision, create_engagement
from .local_endpoint import LocalEndpointError, validate_local_http_url
from .mcp_client import MCPClient, MCPError, is_read_only_tool
from .ollama import OllamaAnalyzer, OllamaError
from .redaction import redact_sensitive
from .store import Store, put_artifact

MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_ANALYSIS_CHARS = 250_000
MAX_PAGINATION_PAGES = 100
_EVIDENCE_TERMS = (
    "history",
    "websocket",
    "organizer",
    "scanner issue",
    "scan issue",
    "finding",
    "active editor",
)
_ACCENT = "38;5;208;1"
_WARNING = "33"
_ERROR = "31"
_INFO = "36"


def _paint(text: str, color: str, stream=None) -> str:
    stream = stream or sys.stdout
    if not stream.isatty() or "NO_COLOR" in os.environ:
        return text
    return f"\033[{color}m{text}\033[0m"


def _render_table(
    headers: tuple[str, ...], rows: list[tuple[str, ...]]
) -> str:
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    header = _paint(
        "  ".join(value.ljust(widths[index]) for index, value in enumerate(headers)),
        _ACCENT,
    )
    separator = "  ".join("-" * width for width in widths)
    body = []
    for row in rows:
        cells = [
            value.ljust(widths[index]) for index, value in enumerate(row)
        ]
        if cells:
            cells[0] = _paint(cells[0], _INFO)
        body.append("  ".join(cells))
    return "\n".join([header, separator, *body])


def _read_json(path: str) -> dict[str, Any]:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"could not read config: {exc}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError("config file exceeds the 1 MiB size limit")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("config must be valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ValueError("config must contain a JSON object")
    return value


def _read_bearer_token(environment_name: str) -> str:
    token = os.environ.get(environment_name)
    if token:
        return token
    if not sys.stdin.isatty():
        raise ValueError(
            f"environment variable {environment_name} is not set and "
            "interactive input is unavailable"
        )
    token = getpass.getpass(f"Burp MCP token for {environment_name}: ")
    if not token:
        raise ValueError("Burp MCP token cannot be empty")
    return token


def _is_pagination_end(result: dict[str, Any]) -> bool:
    content = result.get("content")
    text = (
        content[0].get("text")
        if isinstance(content, list)
        and len(content) == 1
        and isinstance(content[0], dict)
        and content[0].get("type") == "text"
        else None
    )
    return (
        isinstance(text, str) and text.strip() == "Reached end of items"
    )


def _tools_command(args: argparse.Namespace) -> int:
    token = None
    if args.bearer_token_env:
        token = _read_bearer_token(args.bearer_token_env)
    with MCPClient(
        args.endpoint,
        bearer_token=token,
        timeout=args.timeout,
        transport=args.transport,
    ) as client:
        initialized = client.initialize()
        tools = client.list_tools()
    print(
        json.dumps(
            {
                "server": initialized.get("serverInfo"),
                "protocolVersion": initialized.get("protocolVersion"),
                "tools": [
                    {
                        "name": item.get("name"),
                        "description": item.get("description", ""),
                        "read_only_hint": (
                            item.get("annotations", {}).get("readOnlyHint")
                            if isinstance(item.get("annotations"), dict)
                            else None
                        ),
                        "destructive_hint": (
                            item.get("annotations", {}).get("destructiveHint")
                            if isinstance(item.get("annotations"), dict)
                            else None
                        ),
                        "annotations": item.get("annotations", {}),
                        "inputSchema": item.get("inputSchema", {}),
                    }
                    for item in tools
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _setup_command(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if config_path.exists():
        raise ValueError(f"{config_path} already exists; choose another config path")
    endpoint = args.endpoint or (
        "http://127.0.0.1:9876/sse"
        if args.transport == "legacy-sse"
        else "http://127.0.0.1:9877/mcp"
    )
    validate_local_http_url(endpoint)
    token = None
    if args.bearer_token_env:
        token = _read_bearer_token(args.bearer_token_env)

    with MCPClient(
        endpoint,
        bearer_token=token,
        timeout=args.timeout,
        transport=args.transport,
    ) as client:
        client.initialize()
        available = client.list_tools()

    candidates = []
    for tool in available:
        name = tool.get("name")
        description = tool.get("description", "")
        if not isinstance(name, str) or not isinstance(description, str):
            continue
        verb = name.lower().replace(".", "_").replace("-", "_").split("_", 1)[0]
        if verb not in {"get", "list", "read", "search", "inspect"}:
            continue
        searchable = f"{name.replace('_', ' ')} {description}".lower()
        if not any(term in searchable for term in _EVIDENCE_TERMS):
            continue
        if not is_read_only_tool(tool, {name}):
            continue
        schema = tool.get("inputSchema", {})
        properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
        required = schema.get("required", []) if isinstance(schema, dict) else []
        if not isinstance(properties, dict) or not isinstance(required, list):
            continue
        paginates = {"count", "offset"}.issubset(properties)
        if any(
            not isinstance(item, str)
            or (item not in {"count", "offset"} or not paginates)
            for item in required
        ):
            continue
        spec: dict[str, Any] = {"name": name, "arguments": {}}
        if paginates:
            spec.update(
                paginate=True,
                max_pages=20,
                arguments={"count": 25, "offset": 0},
            )
        candidates.append(spec)

    if not candidates:
        raise ValueError(
            "no supported read-only evidence tools were found; run "
            "'burp-assist tools' to inspect the Burp MCP server"
        )

    print(_paint("Read-only evidence tools found", _ACCENT))
    print(
        _render_table(
            ("#", "Tool"),
            [
                (str(index), spec["name"])
                for index, spec in enumerate(candidates, start=1)
            ],
        )
    )
    choice = input(
        _paint("Select numbers separated by commas, or type 'all': ", "1")
    ).strip()
    if choice and choice.lower() != "all":
        try:
            selected_indexes = {
                int(part.strip()) for part in choice.split(",") if part.strip()
            }
        except ValueError as exc:
            raise ValueError("tool selection must be comma-separated numbers") from exc
        if not selected_indexes or any(
            index < 1 or index > len(candidates) for index in selected_indexes
        ):
            raise ValueError("tool selection contains an unknown number")
        selected = [
            spec for index, spec in enumerate(candidates, start=1)
            if index in selected_indexes
        ]
    else:
        selected = candidates

    label = input(_paint("Engagement label: ", "1")).strip()
    if not label:
        raise ValueError("engagement label is required")
    auth_ref = input(
        _paint("Authorization reference (program URL or ticket): ", "1")
    ).strip()
    if not auth_ref:
        raise ValueError("authorization reference is required")
    domains = [
        domain.strip()
        for domain in input(
            _paint("In-scope domains (comma-separated): ", "1")
        ).split(",")
        if domain.strip()
    ]
    if not domains:
        raise ValueError("enter at least one authorized in-scope domain")

    now = time.time()
    database = args.database
    store = Store(database)
    try:
        engagement = create_engagement(
            store,
            "local-operator",
            f"setup-{time.time_ns()}",
            label,
            {"authorization_record": auth_ref},
            now,
        )
        engagement_id = engagement["engagement_id"]
        add_revision(
            store,
            "local-operator",
            f"setup-revision-{time.time_ns()}",
            engagement_id,
            "local-setup",
            {
                "scope": {"domains": domains, "cidrs": []},
                "window": {"valid_from": now, "valid_until": now + 365 * 86400},
                "active_mode": "draft_only",
                "active_tools": [],
                "limits": {"max_requests": 0},
            },
            "local-setup-not-verified",
            now,
            confirmed=True,
        )
    finally:
        store.close()

    config = {
        "mcp_endpoint": endpoint,
        "mcp_transport": args.transport,
        "database": database,
        "engagement_id": engagement_id,
        "read_only_tools": [spec["name"] for spec in selected],
        "tools": selected,
    }
    if args.bearer_token_env:
        config["bearer_token_env"] = args.bearer_token_env
    config_path.parent.mkdir(parents=True, exist_ok=True)
    with config_path.open("x", encoding="utf-8") as file:
        json.dump(config, file, indent=2)
        file.write("\n")
    print(
        json.dumps(
            {
                "config": str(config_path),
                "database": database,
                "engagement_id": engagement_id,
                "selected_tools": [spec["name"] for spec in selected],
                "next": f"burp-assist collect --config {config_path}",
                "analyze": (
                    "burp-assist analyze "
                    f"--database {database} --engagement-id {engagement_id} "
                    "--model YOUR_LOCAL_MODEL"
                ),
            },
            indent=2,
        )
    )
    return 0


def _collect_command(args: argparse.Namespace) -> int:
    config = _read_json(args.config)
    endpoint = config.get("mcp_endpoint", args.endpoint)
    if not isinstance(endpoint, str):
        raise ValueError("mcp_endpoint must be a URL string")
    validate_local_http_url(endpoint)
    database = config.get("database", args.database)
    engagement_id = config.get("engagement_id", args.engagement_id)
    tool_calls = config.get("tools")
    read_only_tools = config.get("read_only_tools")
    transport = config.get("mcp_transport", "streamable-http")
    if not isinstance(transport, str) or transport not in {
        "streamable-http",
        "legacy-sse",
    }:
        raise ValueError("mcp_transport must be streamable-http or legacy-sse")
    if not isinstance(tool_calls, list) or not tool_calls:
        raise ValueError("config.tools must explicitly list at least one approved read-only tool")
    if not isinstance(read_only_tools, list) or any(
        not isinstance(name, str) for name in read_only_tools
    ):
        raise ValueError("config.read_only_tools must be an explicit list of reviewed tool names")
    if not isinstance(database, str) or not database:
        raise ValueError("database path is required in config or --database")
    if not isinstance(engagement_id, str) or not engagement_id:
        raise ValueError("engagement_id is required in config or --engagement-id")

    token = None
    token_env = config.get("bearer_token_env")
    if token_env:
        if not isinstance(token_env, str):
            raise ValueError("bearer_token_env must be an environment variable name")
        token = _read_bearer_token(token_env)

    configured_names = set()
    for spec in tool_calls:
        if not isinstance(spec, dict):
            raise ValueError("each tools entry must be an object")
        name, arguments = spec.get("name"), spec.get("arguments", {})
        if not isinstance(name, str) or not name:
            raise ValueError("every configured tool must have a non-empty name")
        if name in configured_names:
            raise ValueError(f"duplicate configured tool: {name}")
        if not isinstance(arguments, dict):
            raise ValueError(f"arguments for {name} must be an object")
        configured_names.add(name)
    if not configured_names.issubset(set(read_only_tools)):
        raise ValueError("every configured tools entry must also appear in read_only_tools")

    saved = []
    warnings = []
    print(
        _paint(
            f"Connecting to {endpoint} using {transport}...",
            _INFO,
        ),
        file=sys.stderr,
    )
    with MCPClient(
        endpoint,
        bearer_token=token,
        timeout=args.timeout,
        transport=transport,
    ) as client:
        client.initialize()
        print(
            _paint("MCP session initialized; requesting tool inventory...", _INFO),
            file=sys.stderr,
        )
        available = client.list_tools()
        store = Store(database)
        try:
            with store.txn() as cur:
                store.engagement_for_update(cur, engagement_id)
            for spec in tool_calls:
                name = spec["name"]
                arguments = dict(spec.get("arguments", {}))
                paginate = spec.get("paginate", False)
                if not isinstance(paginate, bool):
                    raise ValueError(f"paginate for {name} must be a boolean")
                if paginate:
                    advertised = next(
                        (item for item in available if item.get("name") == name), None
                    )
                    schema = advertised.get("inputSchema", {}) if advertised else {}
                    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
                    count, offset = arguments.get("count"), arguments.get("offset")
                    max_pages = spec.get("max_pages", 10)
                    if not isinstance(properties, dict) or not {
                        "count",
                        "offset",
                    }.issubset(properties):
                        raise ValueError(f"{name} does not advertise count/offset pagination")
                    if (
                        not isinstance(count, int)
                        or isinstance(count, bool)
                        or count < 1
                        or count > 1000
                        or not isinstance(offset, int)
                        or isinstance(offset, bool)
                        or offset < 0
                    ):
                        raise ValueError(
                            f"paginated {name} requires integer count (1-1000) "
                            "and non-negative offset arguments"
                        )
                    if (
                        not isinstance(max_pages, int)
                        or isinstance(max_pages, bool)
                        or not 1 <= max_pages <= MAX_PAGINATION_PAGES
                    ):
                        raise ValueError(
                            f"max_pages for {name} must be between 1 and "
                            f"{MAX_PAGINATION_PAGES}"
                        )
                    page_specs = [
                        (page, offset + page * count, max_pages)
                        for page in range(max_pages)
                    ]
                else:
                    page_specs = [(0, None, None)]

                pagination_complete = not paginate
                for page, page_offset, max_pages in page_specs:
                    page_arguments = dict(arguments)
                    if page_offset is not None:
                        page_arguments["offset"] = page_offset
                    result = client.call_read_only_tool(
                        name,
                        page_arguments,
                        available,
                        set(read_only_tools),
                    )
                    if paginate and _is_pagination_end(result):
                        with store.txn() as cur:
                            audit.append(
                                cur,
                                engagement_id,
                                "BURP_MCP_READ",
                                {
                                    "tool": name,
                                    "page": page,
                                    "offset": page_offset,
                                    "pagination_end": True,
                                },
                                actor="local-operator",
                            )
                        pagination_complete = True
                        break
                    redacted = redact_sensitive(result)
                    data = canonical_json(redacted).encode("utf-8")
                    if len(data) > MAX_ARTIFACT_BYTES:
                        raise ValueError(
                            f"redacted output for {name} is over 2 MiB; narrow the query"
                        )
                    metadata = redact_sensitive(
                        {
                            "tool": name,
                            "server": "local-burp-mcp",
                            "collected_at": time.time(),
                            "page": page if paginate else None,
                            "offset": page_offset,
                        }
                    )
                    with store.txn() as cur:
                        artifact = put_artifact(
                            cur,
                            engagement_id,
                            "excerpt",
                            data,
                            source=f"burp-mcp:{name}",
                            meta=metadata,
                        )
                        audit.append(
                            cur,
                            engagement_id,
                            "BURP_MCP_READ",
                            {
                                "artifact_id": artifact["artifact_id"],
                                "sha256": artifact["sha256"],
                                "tool": name,
                                "page": page if paginate else None,
                                "offset": page_offset,
                            },
                            actor="local-operator",
                        )
                    saved.append(
                        {
                            "tool": name,
                            "artifact_id": artifact["artifact_id"],
                            "sha256": artifact["sha256"],
                            "page": page if paginate else None,
                            "offset": page_offset,
                        }
                    )
                if paginate and not pagination_complete:
                    warnings.append(
                        f"{name}: reached max_pages={max_pages}; more data may remain"
                    )
        finally:
            store.close()
        for warning in warnings:
            print(
                _paint(f"Warning: {warning}", _WARNING, sys.stderr),
                file=sys.stderr,
            )

    print(json.dumps({"collected": saved, "warnings": warnings}, indent=2))
    return 0


def _build_analysis_batches(rows: list[Any]) -> list[list[dict[str, Any]]]:
    records = []
    for row in rows:
        data = bytes(row["bytes"])
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"artifact {row['artifact_id']} exceeds size limit")
        try:
            evidence = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"stored evidence artifact {row['artifact_id']} is malformed"
            ) from exc
        evidence_json = canonical_json(redact_sensitive(evidence))
        record = {
            "artifact_id": row["artifact_id"],
            "sha256": row["sha256"],
            "source": row["source"],
            "evidence_json": evidence_json,
            "evidence_truncated": False,
        }
        if len(canonical_json(record)) > MAX_ANALYSIS_CHARS:
            low, high = 0, len(evidence_json)
            while low < high:
                middle = (low + high + 1) // 2
                candidate = {
                    **record,
                    "evidence_json": evidence_json[:middle] + "[TRUNCATED]",
                    "evidence_truncated": True,
                }
                if len(canonical_json(candidate)) <= MAX_ANALYSIS_CHARS:
                    low = middle
                else:
                    high = middle - 1
            record["evidence_json"] = evidence_json[:low] + "[TRUNCATED]"
            record["evidence_truncated"] = True
        if len(canonical_json(record)) > MAX_ANALYSIS_CHARS:
            raise ValueError(
                f"artifact {row['artifact_id']} metadata exceeds analysis size limit"
            )
        records.append(record)

    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for record in records:
        candidate = [*current, record]
        if current and len(canonical_json(candidate)) > MAX_ANALYSIS_CHARS:
            batches.append(current)
            current = [record]
        else:
            current = candidate
    if current:
        batches.append(current)
    return batches


def _build_report_batches(reports: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for report in reports:
        if len(canonical_json(report)) > MAX_ANALYSIS_CHARS:
            raise ValueError(
                f"Stage-1 partial report {report.get('report_id')} exceeds the "
                "report synthesis input limit"
            )
        candidate = [*current, report]
        if current and len(canonical_json(candidate)) > MAX_ANALYSIS_CHARS:
            batches.append(current)
            current = [report]
        else:
            current = candidate
    if current:
        batches.append(current)
    return batches


def _analyze_command(args: argparse.Namespace) -> int:
    validate_local_http_url(args.ollama_endpoint, allow_path=False)
    analyzer = OllamaAnalyzer(
        args.ollama_endpoint,
        args.model,
        timeout=args.timeout,
    )
    store = Store(args.database)
    try:
        with store.txn() as cur:
            store.engagement_for_update(cur, args.engagement_id)
            rows = cur.execute(
                """SELECT artifact_id, sha256, bytes, source FROM artifacts
                   WHERE engagement_id=? AND kind='excerpt'
                     AND source LIKE 'burp-mcp:%'
                   ORDER BY captured_at, artifact_id""",
                (args.engagement_id,),
            ).fetchall()
        if not rows:
            raise ValueError("no Burp MCP excerpts found for this engagement")
        batches = _build_analysis_batches(rows)
        partial_reports = []
        for batch_index, batch in enumerate(batches, start=1):
            evidence_ids = [record["artifact_id"] for record in batch]
            evidence_hashes = [record["sha256"] for record in batch]
            analysis = analyzer.analyze(
                batch,
                f"batch-{batch_index}",
                approach=args.approach,
            )
            analysis = redact_sensitive(analysis)
            if len(analysis) > MAX_ANALYSIS_CHARS:
                raise ValueError(
                    f"Stage-1 report for batch {batch_index} exceeds the "
                    "synthesis input limit; use a model with a shorter report"
                )
            partial_reports.append(
                {
                    "report_id": f"stage1-batch-{batch_index}",
                    "evidence_artifact_ids": evidence_ids,
                    "report": analysis,
                }
            )

        report_round = 0
        while len(partial_reports) > 1:
            report_round += 1
            if report_round > 8:
                raise ValueError(
                    "Stage-1 reports could not be synthesized within 8 passes; "
                    "reduce collected evidence or use a shorter-report model"
                )
            report_batches = _build_report_batches(partial_reports)
            if len(report_batches) >= len(partial_reports):
                raise ValueError(
                    "Stage-1 reports are too large to combine; reduce collected "
                    "evidence or use a shorter-report model"
                )
            merged_reports = []
            for merge_index, report_batch in enumerate(report_batches, start=1):
                merged = redact_sensitive(
                    analyzer.synthesize_stage1(
                        report_batch,
                        f"synthesis-{report_round}-{merge_index}",
                        approach=args.approach,
                    )
                )
                if len(merged) > MAX_ANALYSIS_CHARS:
                    raise ValueError(
                        "Stage-1 synthesis output exceeds the synthesis input "
                        "limit; use a model with a shorter report"
                    )
                merged_reports.append(
                    {
                        "report_id": f"stage1-synthesis-{report_round}-{merge_index}",
                        "evidence_artifact_ids": list(
                            dict.fromkeys(
                                artifact_id
                                for partial in report_batch
                                for artifact_id in partial["evidence_artifact_ids"]
                            )
                        ),
                        "report": merged,
                    }
                )
            partial_reports = merged_reports

        analysis = partial_reports[0]["report"]
        evidence_ids = list(
            dict.fromkeys(
                record["artifact_id"]
                for batch in batches
                for record in batch
            )
        )
        evidence_hashes = [
            record["sha256"] for batch in batches for record in batch
        ]
        output_bytes = analysis.encode("utf-8")
        if len(output_bytes) > MAX_ARTIFACT_BYTES:
            raise ValueError("Stage-1 report exceeded the 2 MiB artifact limit")
        metadata = {
            "stage": "stage-1-application-reconnaissance",
            "evidence_artifact_ids": evidence_ids,
            "evidence_sha256s": evidence_hashes,
            "model": args.model,
            "analysis_scope": (
                "evidence-backed reconnaissance; offline analysis only; "
                "no requests or scans; analyst review required"
            ),
            "approach": args.approach,
            "evidence_batch_count": len(batches),
            "synthesis_passes": report_round,
        }
        with store.txn() as cur:
            draft = put_artifact(
                cur,
                args.engagement_id,
                "draft",
                output_bytes,
                source="local-ollama",
                meta=metadata,
            )
            audit.append(
                cur,
                args.engagement_id,
                "LOCAL_ANALYSIS_CREATED",
                {
                    "analysis_artifact_id": draft["artifact_id"],
                    "evidence_artifact_ids": evidence_ids,
                    "model": args.model,
                    "stage": "stage-1-application-reconnaissance",
                },
                actor="local-operator",
            )
        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                with output_path.open("x", encoding="utf-8") as file:
                    file.write(analysis)
                    file.write("\n")
            except FileExistsError as exc:
                raise ValueError(
                    f"report output already exists: {output_path}; choose another "
                    "path to avoid overwriting it"
                ) from exc
            print(
                json.dumps(
                    {
                        "report_path": str(output_path),
                        "analysis_artifact_id": draft["artifact_id"],
                        "evidence_artifact_ids": evidence_ids,
                        "evidence_batch_count": len(batches),
                        "synthesis_passes": report_round,
                    },
                    indent=2,
                )
            )
        else:
            print(analysis)
    finally:
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="burp-assist",
        description="Local, read-only Burp MCP evidence collection and Ollama triage.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    tools = commands.add_parser(
        "tools", help="inspect Burp MCP tools; does not call any tools"
    )
    tools.add_argument("--endpoint", default="http://127.0.0.1:9877/mcp")
    tools.add_argument(
        "--transport",
        choices=("streamable-http", "legacy-sse"),
        default="streamable-http",
    )
    tools.add_argument(
        "--bearer-token-env",
        help="environment variable containing the Burp agent token",
    )
    tools.add_argument("--timeout", type=float, default=20)
    tools.set_defaults(run=_tools_command)

    setup = commands.add_parser(
        "setup",
        help="connect to local Burp and create a reviewed read-only config",
    )
    setup.add_argument(
        "--endpoint",
        help="local MCP endpoint (defaults to the standard port for the transport)",
    )
    setup.add_argument(
        "--transport",
        choices=("streamable-http", "legacy-sse"),
        default="streamable-http",
    )
    setup.add_argument("--bearer-token-env")
    setup.add_argument("--config", default="burp-assist.json")
    setup.add_argument("--database", default="burp-assist.sqlite")
    setup.add_argument("--timeout", type=float, default=20)
    setup.set_defaults(run=_setup_command)

    collect = commands.add_parser(
        "collect", help="call explicitly configured, operator-reviewed read-only MCP tools"
    )
    collect.add_argument("--config", required=True)
    collect.add_argument("--database")
    collect.add_argument("--engagement-id")
    collect.add_argument("--endpoint")
    collect.add_argument("--timeout", type=float, default=30)
    collect.set_defaults(run=_collect_command)

    analyze = commands.add_parser(
        "analyze", help="analyze locally stored, redacted Burp evidence with Ollama"
    )
    analyze.add_argument("--database", required=True)
    analyze.add_argument("--engagement-id", required=True)
    analyze.add_argument(
        "--output",
        help="optional Markdown report path; fails if the path already exists",
    )
    analyze.add_argument("--ollama-endpoint", default="http://127.0.0.1:11434")
    analyze.add_argument("--model", required=True)
    analyze.add_argument(
        "--approach",
        choices=("both", "passive", "active"),
        default="both",
        help=(
            "Stage-1 analysis lens; active means offline hypothesis prioritization "
            "only, not active testing (default: both)"
        ),
    )
    analyze.add_argument("--timeout", type=float, default=180)
    analyze.set_defaults(run=_analyze_command)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.run(args)
        if result == 0 and sys.stderr.isatty():
            print(
                _paint(
                    "Safety: this workflow does not send target requests or start scans.",
                    "2;36",
                    sys.stderr,
                ),
                file=sys.stderr,
            )
        return result
    except (KeyboardInterrupt, EOFError):
        print(
            _paint("\nCancelled by user or input closed.", _WARNING, sys.stderr),
            file=sys.stderr,
        )
        return 130
    except (ValueError, KeyError, LocalEndpointError, MCPError, OllamaError) as exc:
        print(_paint(f"error: {exc}", _ERROR, sys.stderr), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
