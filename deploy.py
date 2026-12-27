from __future__ import annotations

import getpass
import os
import subprocess
import sys
import venv
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def _paint(text: str, color: str) -> str:
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return text
    return f"\033[{color}m{text}\033[0m"


def main() -> int:
    if sys.version_info < (3, 11):
        print(_paint("Burp Assist requires Python 3.11 or newer.", "31"), file=sys.stderr)
        return 2

    environment = ROOT / ".venv"
    if not environment.exists():
        print(_paint("Burp Assist", "38;5;208;1"))
        print(_paint("> Creating the local .venv...", "36"))
        venv.EnvBuilder(with_pip=True).create(environment)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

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

    print(f"\n{_paint('Choose your local Burp connection', '38;5;208;1')}")
    print(_paint("1. Built-in Burp Professional MCP", "1"))
    print(_paint("   Streamable HTTP at 127.0.0.1:9877/mcp; requires an agent token.", "2"))
    print(_paint("2. PortSwigger MCP Server extension", "1"))
    print(_paint("   Legacy SSE at 127.0.0.1:9876/sse; no bearer token prompt.", "2"))
    print(_paint("Start the selected Burp MCP server on loopback first.", "2"))
    choice = input(_paint("Choose transport [1]: ", "1")).strip() or "1"
    if choice not in {"1", "2"}:
        print(_paint("Choose 1 or 2.", "31"), file=sys.stderr)
        return 2

    transport = "streamable-http" if choice == "1" else "legacy-sse"
    command = [
        str(python),
        "-m",
        "copilot_contract",
        "setup",
        "--transport",
        transport,
    ]
    child_env = os.environ.copy()
    if choice == "1":
        token = getpass.getpass(
            _paint("Burp MCP agent token (input hidden): ", "1")
        )
        if not token:
            print(
                _paint("A Burp MCP token is required for the built-in server.", "31"),
                file=sys.stderr,
            )
            return 2
        child_env["BURP_MCP_TOKEN"] = token
        command.extend(["--bearer-token-env", "BURP_MCP_TOKEN"])

    subprocess.run(command, cwd=ROOT, env=child_env, check=True)
    print(
        "\n"
        + _paint("Setup complete.", "32;1")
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
            "\nCancelled. Re-run `python deploy.py` whenever you're ready.",
            file=sys.stderr,
        )
        return 130
    except subprocess.CalledProcessError as exc:
        print(
            f"Setup stopped because a command exited with status {exc.returncode}.",
            file=sys.stderr,
        )
        return exc.returncode or 1


if __name__ == "__main__":
    raise SystemExit(run())
