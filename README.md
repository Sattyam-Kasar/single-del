# Burp Assist

Burp Assist collects selected Burp MCP evidence, redacts common credentials,
stores evidence and audit events in SQLite, and asks a local Ollama model for
an evidence-cited Stage-1 application reconnaissance and attack-surface
report. Both the built-in Burp Professional MCP server and the PortSwigger
MCP Server extension's Streamable HTTP endpoint are supported. Legacy SSE is
also available as a manual compatibility transport. Burp MCP and Ollama must
be reachable on the same laptop through
loopback addresses. There is no Tailnet, Colab connection, remote model call,
request-sending tool, or autonomous scan in this workflow.

## Quick start

Requires Python 3.11 or newer.

```sh
git clone https://github.com/Sattyam-Kasar/single-del.git && cd single-del && python deploy.py
```

Start the Burp MCP server on loopback first. The bootstrap creates a local
Python environment, installs Burp Assist, asks which Burp MCP transport to
use, securely prompts for the built-in server token, then launches the guided
setup. The transport choices are briefly described in the prompt; Ctrl+C
cancels cleanly, and the token is not saved. Use `py deploy.py` instead of
`python deploy.py` on Windows. Rerunning the command reuses `.venv`; if the
config already exists, it shows the existing collect/analyze commands without
reconfiguring or overwriting anything. The CLI uses color only in terminals;
set `NO_COLOR=1` to disable it. Interactive commands show a concise safety
footer on stderr so JSON output remains machine-readable.

The wizard lists supported read-only history/finding tools and asks which to
configure, plus an engagement label, authorization reference, and in-scope
domain(s). It creates `burp-assist.json` and `burp-assist.sqlite`; it does not
collect evidence or send requests. Install and start Ollama separately, then
activate `.venv` (`source .venv/bin/activate` or
`.venv\Scripts\Activate.ps1`) and run the displayed collect/analyze commands.

```sh
burp-assist collect --config burp-assist.json
burp-assist analyze --database burp-assist.sqlite \
  --engagement-id YOUR_ENGAGEMENT_ID --model YOUR_LOCAL_MODEL \
  --output stage1-assessment.md
```

If no supported tools appear, run
`burp-assist tools` to inspect the Burp server. See the
[deployment and testing guide](docs/DEPLOY_AND_TEST.md) for Windows
activation, custom endpoints, and troubleshooting.

## Manual setup reference

`burp-assist tools` lists server tools and schemas without invoking them.
Start the MCP server in Burp and keep it bound to loopback.

To update an existing clone before rerunning setup, run `git pull --ff-only`
from the repository directory. `deploy.py` reuses the checkout and does not
silently fetch or replace local source changes.

**Built-in Burp Professional MCP** uses Streamable HTTP and the default
`http://127.0.0.1:9877/mcp` endpoint. In Burp, create an agent and its token.
Enter the token without echoing it, then inspect the tools:

```sh
read -rsp "Burp MCP agent token: " BURP_MCP_TOKEN; printf '\n'; export BURP_MCP_TOKEN
burp-assist tools \
  --endpoint http://127.0.0.1:9877/mcp \
  --transport streamable-http \
  --bearer-token-env BURP_MCP_TOKEN
```

**PortSwigger MCP Server extension** uses Streamable HTTP at
`http://127.0.0.1:9876/mcp`. Burp Assist negotiates the MCP protocol version
and reuses the `MCP-Session-Id` returned by initialize; this endpoint does not
need a bearer token:

```sh
burp-assist tools \
  --endpoint http://127.0.0.1:9876/mcp \
  --transport streamable-http
```

For older extension configurations that expose SSE, select `legacy-sse` and
use the exact local SSE URL, commonly `http://127.0.0.1:9876/sse`. `tools`
only initializes MCP and lists tools; it does not call tools or send requests
to a target. The extension's packaged stdio proxy is not supported. See
[Burp MCP](https://portswigger.net/burp/pro/mcp-server) and the
[extension's transport notes](https://github.com/PortSwigger/mcp-server).

## Manual engagement record

The collection command attaches evidence to an existing engagement. Create
and confirm an engagement record first, using a reference to your authorized
bug-bounty scope. This example creates a draft-only record and does not issue
any Burp requests:

```sh
python - <<'PY'
import time
from copilot_contract import Store, create_engagement, add_revision

now = int(time.time())
store = Store("burp-assist.sqlite")
engagement = create_engagement(
    store, "local-operator", "create-demo-1", "authorized-bounty",
    {"authorization_record": "replace-with-your-program/reference"}, now
)
add_revision(
    store, "local-operator", "revision-demo-1",
    engagement["engagement_id"], "scope-1",
    {
        "scope": {"domains": ["replace-with-in-scope-host.example"], "cidrs": []},
        "window": {"valid_from": now, "valid_until": now + 86400},
        "active_mode": "draft_only",
        "active_tools": [],
        "limits": {"max_requests": 0},
    },
    "operator-confirmed",
    now,
    confirmed=True,
)
print(engagement["engagement_id"])
store.close()
PY
```

Replace the placeholder scope and authorization reference with the program's
actual rules. Save the printed engagement ID for the config. The prototype
stores the revision signature string but does not verify it; do not treat it
as an authorization enforcement mechanism.

## Configure and collect

Copy `examples/burp-assist.example.json` to a private local file. It is
preconfigured for the legacy SSE extension and its read-only HTTP history,
WebSocket history, and existing scanner issue tools. Set the engagement ID
and database path. The endpoint and transport must match your Burp server.
For the built-in server, change them to `http://127.0.0.1:9877/mcp` and
`streamable-http`, and set `"bearer_token_env": "BURP_MCP_TOKEN"`.

For the extension, useful read-only evidence tools include
`get_proxy_http_history`, `get_proxy_websocket_history`, and
`get_scanner_issues`; the last reads existing scan results and does not start a
scan. Other exact read-only extension names accepted by the local allowlist
are `get_proxy_http_history_regex`, `get_proxy_websocket_history_regex`,
`get_organizer_items`, `get_organizer_items_regex`, and
`get_active_editor_contents`. The extension's MCP implementation does not
attach read-only annotations to its tools, so Burp Assist allows only this
fixed set of verified read-only extension tool names, and only when each name
is explicitly in `read_only_tools`. For other servers, collection requires
`readOnlyHint: true`; destructive annotations and names associated with
sending, replay, scanning, or execution are refused. Tool names/annotations are
not a security guarantee, so inspect the actual tool list and keep the
operator allowlist narrow.

The sample uses bounded pagination: 25 entries per page, up to 20 pages per
tool. Increase `max_pages` (up to 100) if the local proxy history is larger.
If the cap is reached, collection reports that additional history may remain;
no pages are silently described as complete.

In the extension's MCP settings, allow access to Proxy HTTP history and
WebSocket history if you want to collect them. Keep automatic target approval
and configuration editing disabled; do not enable script mode. For the
built-in server, enable only the read-only tools in the agent's Tools tab; use
its Activity log and pause control to monitor or stop the client.

```sh
burp-assist collect --config burp-assist.json
```

Only listed tools are called. Their returned content is redacted before it is
stored as an evidence artifact; each successful collection adds an audit
event. Collection does not automatically crawl, fuzz, replay, or send requests
to the target. Avoid putting unredacted secrets in tool arguments or config.
The redactor covers common credential field names, auth headers, bearer
values, private-key blocks, and secret query parameters, but it is not a
guarantee that all sensitive data is removed. Review collected artifacts
before sharing them.

If the MCP server requires a bearer token, set `bearer_token_env` in the config
to an environment variable name; the CLI securely prompts for it when the
variable is unset. Never put the token directly in the JSON file.

## Analyze with local Ollama

Install and start Ollama locally, then ensure the model you want is available
(`ollama list`). `analyze` runs the Stage-1 reconnaissance report over
collected Burp artifacts. It prints Markdown to stdout; `--output` saves a
copy and refuses to overwrite an existing file.

```sh
burp-assist analyze \
  --database burp-assist.sqlite \
  --engagement-id YOUR_ENGAGEMENT_ID \
  --model YOUR_LOCAL_MODEL \
  --output stage1-assessment.md
```

The default Ollama endpoint is `http://127.0.0.1:11434`. Override it only with
a loopback URL. The report includes observed HTTP/API inventory, parameters,
WebSocket/real-time data, auth/session and access-control observations,
workflows, sensitive-data evidence, security leads, and missing evidence.
Large captures are analyzed in bounded batches and synthesized into one
report. Each report is saved in SQLite and linked to its source artifacts in
the audit log.

The default `--approach both` returns separate passive-observation and
active-hypothesis sections. `--approach passive` limits analysis to recorded
facts; `--approach active` derives cautious hypotheses from those facts.
“Active” here means offline analysis only: the assistant cannot send probe
requests, generate request payloads, or run active scans. Existing Burp
records are the only evidence source. The report is limited to data returned
by configured read-only Burp tools; unavailable sources such as Site Map,
Logger, source code, or browser storage are marked unknown, not assumed empty.
Large evidence is marked truncated. Treat the report as an analyst aid, not a
complete project inventory or verified vulnerability assessment.

## Limits and safety

- Both network clients reject non-loopback hosts, URL credentials, and
  redirects; environment proxy settings cannot route traffic away from
  localhost.
- Collection can invoke only explicitly configured, operator-reviewed tools.
  The legacy extension uses a fixed local allowlist because it omits MCP
  read-only annotations; other tools require read-only annotations.
- The `tools`, `collect`, and `analyze` workflow does not send target requests
  or start scans; `get_scanner_issues` only reads existing findings. The
  separate prototype library exports an approval-gated `dispatch_active` API
  that calls a caller-supplied egress boundary. This repository provides no
  production network boundary; its dispatch test uses a mock. That API is not
  connected to the Burp MCP collector or Ollama analyzer.
- No active scanner or autonomous test runner is provided by this workflow.
  Active analysis is offline hypothesis review, not active testing.
- The local model prompt is guidance, not a safety boundary. Evidence may
  contain untrusted instructions; review outputs and artifacts.
- SQLite and its local audit chain are not independently anchored or
  tamper-proof against an administrator with access to the database.

## Development

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

For end-to-end setup and verification with a local Burp MCP server and
Ollama, see the [deploy and test guide](docs/DEPLOY_AND_TEST.md).
