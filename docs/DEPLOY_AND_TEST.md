# Deploy and test Burp Assist locally

This guide covers the two supported local Burp MCP transports and a local
Ollama instance. Burp Assist only collects explicitly configured read-only
evidence. It does not send target requests, launch scans, or run autonomous
tests.

## Quick start

1. Start the Burp MCP server on loopback, then run this single command:

   ```sh
   git clone https://github.com/Sattyam-Kasar/single-del.git && cd single-del && python deploy.py
   ```

   On Windows, use `py deploy.py` instead of `python deploy.py`.

2. Choose the built-in Burp MCP or legacy extension when prompted. The
   bootstrap creates a virtual environment and installs the project. Follow
   the prompts to select read-only tools and enter your authorization
   reference and in-scope domain(s). Setup writes `burp-assist.json` and
   `burp-assist.sqlite` (both are git-ignored); it does not collect Burp data
   or send traffic. The transport menu explains each choice; Ctrl+C cancels
   cleanly without saving the token. Rerunning the bootstrap reuses `.venv`
   and reports existing setup commands rather than overwriting config. Colors
   are disabled automatically for non-terminal output; set `NO_COLOR=1` to
   disable them in a terminal. The safety footer is written to stderr, keeping
   JSON output on stdout clean.
3. Activate the created `.venv` (`source .venv/bin/activate`, or
   `.venv\Scripts\Activate.ps1` in PowerShell). With Ollama installed and
   running with a model available, collect and analyze:

   ```sh
   burp-assist collect --config burp-assist.json
   burp-assist analyze --database burp-assist.sqlite \
     --engagement-id YOUR_ENGAGEMENT_ID --model YOUR_LOCAL_MODEL \
     --output stage1-assessment.md
   ```

The setup output includes the engagement ID and ready-to-copy collect/analyze
commands. The default endpoints are
`127.0.0.1:9877/mcp` for built-in MCP and `127.0.0.1:9876/mcp` for the
PortSwigger extension. Add `--endpoint URL` to `burp-assist setup` to override
a default.
On Windows, use `.venv\Scripts\Activate.ps1` to activate the environment; the
project commands are otherwise the same.

When applying a newer published fix to an existing clone, first run
`git pull --ff-only` from the repository directory, then rerun
`python deploy.py`. The bootstrap reuses the existing checkout and does not
silently fetch updates or overwrite local source changes.

## Requirements

- Python 3.11 or later.
- Burp Suite Professional with either its built-in MCP server or the
  PortSwigger MCP Server extension.
- Ollama running on the same laptop, with a model already available locally.
- An authorized engagement reference and only in-scope Burp history. The
  setup wizard creates a local draft-only record for the supplied scope.

Both network endpoints must use loopback addresses. The analyzer sends
redacted evidence only to local Ollama; review it before sharing or exporting.

## 1. Install the project manually

From the repository root:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

Run the offline test suite:

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

These tests use local mock HTTP servers; they do not connect to a real Burp
instance or target.

## 2. Start Burp MCP and inspect its tools

Keep the MCP server bound to `127.0.0.1`. `burp-assist tools` initializes MCP
and lists tool names, descriptions, annotations, and schemas. It does not call
any listed tool.

### Built-in Burp Professional MCP

Create an agent in Burp and copy its token. Enter the token without echoing it,
then list tools:

```sh
read -rsp "Burp MCP agent token: " BURP_MCP_TOKEN; printf '\n'; export BURP_MCP_TOKEN
burp-assist tools \
  --endpoint http://127.0.0.1:9877/mcp \
  --transport streamable-http \
  --bearer-token-env BURP_MCP_TOKEN
```

In the agent's Burp **Tools** tab, enable only tools that are read-only and
needed for reviewing already captured evidence. Keep the **Activity** tab
available to monitor calls and pause the agent if needed.

### PortSwigger MCP Server extension

Use the extension's local Streamable HTTP server at
`http://127.0.0.1:9876/mcp`. The MCP server returns a session ID from
`initialize`; Burp Assist sends that ID on subsequent requests and negotiates
the server-selected protocol version. No bearer token is needed for this
local endpoint:

```sh
burp-assist tools \
  --endpoint http://127.0.0.1:9876/mcp \
  --transport streamable-http
```

If an older extension configuration exposes only SSE, connect manually with
`--transport legacy-sse` and the loopback SSE endpoint, typically
`http://127.0.0.1:9876/sse`. The packaged stdio proxy is not supported.

If setup times out, note whether it printed “MCP session initialized; requesting
tool inventory...”. If it did, the timeout occurred during `tools/list`; if
not, it happened during initialize or the initialized notification. The error
also names the MCP method that timed out. Verify the endpoint from the same
machine and port Burp is listening on.

For this extension, Burp Assist's fixed read-only allowlist includes
`get_proxy_http_history`, `get_proxy_websocket_history`, and
`get_scanner_issues` (which reads existing findings; it does not start a
scan). It also includes the corresponding regex history readers, Organizer
readers, and `get_active_editor_contents`. The exact names must still be
explicitly configured. Keep automatic target approval, configuration editing,
and Script mode disabled. Grant only the history access your review needs.

## 3. Create an engagement record manually (optional)

The quick-start `setup` command creates a draft-only engagement and prints its
ID. If configuring manually instead, create the record using the example in
the [main README](../README.md#manual-engagement-record). Replace its scope and
authorization placeholders with the actual program details. This example
creates no Burp traffic.

The prototype stores a revision signature string but does not verify it; the
engagement record is not an authorization enforcement system.

## 4. Configure and collect existing evidence

Copy the extension example config and edit the engagement ID and database
path:

```sh
cp examples/burp-assist.example.json burp-assist.json
```

The example selects HTTP history, WebSocket history, and existing scanner
issues. It reads 25 records per page, up to 20 pages per tool. Raise
`max_pages` (up to 100) if needed. If the limit is reached, the CLI reports
that more data may remain. Each configured tool must appear in both
`tools` and `read_only_tools`.

For the built-in server, edit `mcp_endpoint` to
`http://127.0.0.1:9877/mcp`, set `mcp_transport` to `streamable-http`, and add
`"bearer_token_env": "BURP_MCP_TOKEN"`. The CLI securely prompts for the token
if the environment variable is unset. For servers other than the legacy extension,
the MCP tool must advertise `readOnlyHint: true`; destructive tools are
refused.

Check that the config is valid JSON and collect:

```sh
python -m json.tool burp-assist.json >/dev/null
burp-assist collect --config burp-assist.json
```

The output lists artifact IDs and hashes. An audit entry is recorded for
each saved page and for the end of paginated history. If there is no history,
first capture ordinary, authorized in-scope traffic using Burp yourself;
Burp Assist will only read the resulting history.

## 5. Analyze with local Ollama

Ensure Ollama is running and the chosen model is present:

```sh
ollama list
```

Then generate a Stage-1 reconnaissance report from the collected Burp MCP
excerpts for the engagement:

```sh
burp-assist analyze \
  --database burp-assist.sqlite \
  --engagement-id YOUR_ENGAGEMENT_ID \
  --model YOUR_LOCAL_MODEL \
  --approach both \
  --output stage1-assessment.md
```

The default endpoint is `http://127.0.0.1:11434`. Markdown is printed to
stdout; `--output` saves a copy and refuses to overwrite an existing file.
The report covers observed HTTP/API inventory, parameters, WebSocket/real-time
evidence, auth/session and access-control observations, workflows,
sensitive-data evidence, prioritized security leads, and missing-evidence
requirements. `both` includes observed facts and offline testing priorities;
`passive` focuses on facts; `active` means offline hypothesis prioritization,
not active testing. Bounded artifact batches are analyzed and synthesized
into one report, citing artifact IDs. The report is saved in SQLite with audit
entries.

The report covers only artifacts returned by configured read-only Burp MCP
tools. It is not proof of a complete Burp project inventory. Uncollected Site
Map, Logger, browser storage, source files, or unavailable protocol details
are marked unknown/not provided. Model-generated architecture and security
leads require analyst verification.

Treat every model result as an unverified triage lead. Review the cited
evidence in Burp before drawing conclusions. The model cannot invoke Burp
tools, send requests, or launch scans.

## Verify saved artifacts and audit events

Use Python's built-in SQLite support to check that collection and analysis
created records:

```sh
python - <<'PY'
from copilot_contract import Store

store = Store("burp-assist.sqlite")
with store.txn() as cur:
    rows = cur.execute(
        """SELECT kind, source, COUNT(*) AS count
           FROM artifacts
           GROUP BY kind, source
           ORDER BY kind, source"""
    ).fetchall()
    for row in rows:
        print(row["kind"], row["source"], row["count"])
store.close()
PY
```

Expected sources include `burp-mcp:<tool-name>` for collected evidence and
`local-ollama` for draft analysis. The audit chain is local and is not
independently anchored; redaction is best-effort, so do not treat either as a
production-grade compliance or confidentiality guarantee.

## Safe operating boundary

The MCP collector accepts only explicitly allowlisted read-only tools. The
Ollama analyzer has no tool interface. No target request sender, active scan
tool, or autonomous test runner is included in this workflow. The separate
prototype `dispatch_active` library hook calls a caller-supplied boundary and
is not connected to the collector or analyzer; this repository includes no
production network boundary.
