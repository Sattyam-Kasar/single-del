from __future__ import annotations

import getpass
import os
import subprocess
import sys
import venv
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def main() -> int:
    if sys.version_info < (3, 11):
        print("Burp Assist requires Python 3.11 or newer.", file=sys.stderr)
        return 2

    environment = ROOT / ".venv"
    if not environment.exists():
        print("Creating the local Python environment...")
        venv.EnvBuilder(with_pip=True).create(environment)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

    print("Installing Burp Assist...")
    subprocess.run(
        [str(python), "-m", "pip", "install", "-e", str(ROOT)],
        cwd=ROOT,
        check=True,
    )

    print("\nStart the Burp MCP server on loopback before continuing.")
    print("1. Built-in Burp Professional MCP (Streamable HTTP)")
    print("2. PortSwigger MCP Server extension (legacy SSE)")
    choice = input("Choose transport [1]: ").strip() or "1"
    if choice not in {"1", "2"}:
        print("Choose 1 or 2.", file=sys.stderr)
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
        token = getpass.getpass("Burp MCP agent token (input hidden): ")
        if not token:
            print("A Burp MCP token is required for the built-in server.", file=sys.stderr)
            return 2
        child_env["BURP_MCP_TOKEN"] = token
        command.extend(["--bearer-token-env", "BURP_MCP_TOKEN"])

    subprocess.run(command, cwd=ROOT, env=child_env, check=True)
    print(
        "\nBurp Assist is installed and configured. Ollama must be installed "
        "and running locally with a model available before analysis."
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


if __name__ == "__main__":
    raise SystemExit(main())
