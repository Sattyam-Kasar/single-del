from __future__ import annotations

import getpass
import json
import os
import subprocess
import sys
import venv
from pathlib import Path


ROOT = Path(__file__).resolve().parent
_ACCENT = "38;5;208;1"
_SUCCESS = "32;1"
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
    heading = _paint(
        "  ".join(value.ljust(widths[index]) for index, value in enumerate(headers)),
        _ACCENT,
    )
    separator = "  ".join("-" * width for width in widths)
    body = []
    for row in rows:
        cells = [value.ljust(widths[index]) for index, value in enumerate(row)]
        if cells:
            cells[0] = _paint(cells[0], _INFO)
        body.append("  ".join(cells))
    return "\n".join([heading, separator, *body])


def main() -> int:
    if sys.version_info < (3, 11):
        print(
            _paint("Burp Assist requires Python 3.11 or newer.", _ERROR, sys.stderr),
            file=sys.stderr,
        )
        return 2

    environment = ROOT / ".venv"
    if environment.exists():
        print(_paint("> Reusing the local .venv...", "36"))
    else:
        print(_paint("Burp Assist", "38;5;208;1"))
        print(_paint("> Creating the local .venv...", "36"))
        venv.EnvBuilder(with_pip=True).create(environment)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

    installed = subprocess.run(
        [str(python), "-m", "pip", "show", "copilot-contract"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0
    if installed:
        print(_paint("> Burp Assist is already installed in .venv.", "32"))
    else:
        print(_paint("> Installing from pyproject.toml...", "36"))
        subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--quiet",
                "--disable-pip-version-check",
                "-e",
                str(ROOT),
            ],
            cwd=ROOT,
            check=True,
        )

    config_path = ROOT / "burp-assist.json"
    if config_path.exists():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(
                _paint(
                    f"Existing config could not be read: {exc}. "
                    "It was left untouched.",
                    _ERROR,
                    sys.stderr,
                ),
                file=sys.stderr,
            )
            return 2
        database = config.get("database") if isinstance(config, dict) else None
        engagement_id = (
            config.get("engagement_id") if isinstance(config, dict) else None
        )
        if not isinstance(database, str) or not isinstance(engagement_id, str):
            print(
                _paint(
                    "Existing config is missing its database or engagement ID. "
                    "It was left untouched.",
                    _ERROR,
                    sys.stderr,
                ),
                file=sys.stderr,
            )
            return 2
        print(
            _paint(
                "\nExisting Burp Assist setup found; leaving it unchanged.",
                _SUCCESS,
            )
        )
        print(f"Collect: burp-assist collect --config {config_path.name}")
        print(
            "Analyze: burp-assist analyze "
            f"--database {database} --engagement-id {engagement_id} "
            "--model YOUR_LOCAL_MODEL"
        )
        print("To make a separate setup, use `burp-assist setup --config NEW.json`.")
        if os.name == "nt":
            print(r"Activate the environment: .venv\Scripts\Activate.ps1")
        else:
            print("Activate the environment: source .venv/bin/activate")
        return 0

    print(f"\n{_paint('Choose your local Burp connection', _ACCENT)}")
    print(
        _render_table(
            ("#", "Burp MCP", "Transport / endpoint", "Auth"),
            [
                (
                    "1",
                    "Built-in Professional",
                    "Streamable HTTP / 127.0.0.1:9877/mcp",
                    "Token",
                ),
                (
                    "2",
                    "PortSwigger extension",
                    "Streamable HTTP / 127.0.0.1:9876/mcp",
                    "None",
                ),
            ],
        )
    )
    print(_paint("Start the selected Burp MCP server on loopback first.", "2"))
    choice = input(_paint("Choose transport [1]: ", "1")).strip() or "1"
    if choice not in {"1", "2"}:
        print(_paint("Choose 1 or 2.", _ERROR, sys.stderr), file=sys.stderr)
        return 2

    transport = "streamable-http"
    command = [
        str(python),
        "-m",
        "copilot_contract",
        "setup",
        "--transport",
        transport,
    ]
    if choice == "2":
        command.extend(["--endpoint", "http://127.0.0.1:9876/mcp"])
    child_env = os.environ.copy()
    if choice == "1":
        token = getpass.getpass(
            _paint("Burp MCP agent token (input hidden): ", "1")
        )
        if not token:
            print(
                _paint(
                    "No token entered; setup was not started. "
                    "Rerun deploy.py when the token is ready.",
                    _WARNING,
                    sys.stderr,
                ),
                file=sys.stderr,
            )
            return 2
        child_env["BURP_MCP_TOKEN"] = token
        command.extend(["--bearer-token-env", "BURP_MCP_TOKEN"])

    subprocess.run(command, cwd=ROOT, env=child_env, check=True)
    print(
        "\n"
        + _paint("Setup complete.", _SUCCESS)
        + " Ollama must be installed and running locally with a model "
        "available before analysis."
    )
    if os.name == "nt":
        print(r"Activate the environment for follow-up commands: .venv\Scripts\Activate.ps1")
    else:
        print("Activate the environment for follow-up commands: source .venv/bin/activate")
    if choice == "1":
        print(
            "Collection will securely prompt for the Burp token again unless "
            "BURP_MCP_TOKEN is set in your shell."
        )
    return 0


def run() -> int:
    try:
        return main()
    except (KeyboardInterrupt, EOFError):
        print(
            _paint(
                "\nCancelled. Re-run `python deploy.py` whenever you're ready.",
                _WARNING,
                sys.stderr,
            ),
            file=sys.stderr,
        )
        return 130
    except subprocess.CalledProcessError as exc:
        print(
            _paint(
                f"Setup stopped because a command exited with status {exc.returncode}.",
                _ERROR,
                sys.stderr,
            ),
            file=sys.stderr,
        )
        return exc.returncode or 1


if __name__ == "__main__":
    raise SystemExit(run())
