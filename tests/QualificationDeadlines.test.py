"""Exercise qualification deadlines with disposable local child processes."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


TESTS = Path(__file__).resolve().parent
MCP = runpy.run_path(str(TESTS / "PublishedCatalogMcp.test.py"))
TIMEOUT = 1

STALL = """
import os
from pathlib import Path
import sys
import time

if sys.argv[2] == "partial":
    assert sys.stdin.readline()
    print('{"jsonrpc":', end="", flush=True)
Path(sys.argv[1]).write_text(str(os.getpid()))
time.sleep(30)
"""


def expect_timeout(label, invoke):
    try:
        invoke()
    except TimeoutError as error:
        assert str(error) == f"{label} timed out after {TIMEOUT}s", error
    else:
        raise AssertionError(f"{label} returned without a timeout")


def check_reaped(pid_file):
    pid = int(pid_file.read_text())
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return
    raise AssertionError(f"Child {pid} was not reaped by the deadline handler")


with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    mcp_pid = work / "mcp.pid"
    with subprocess.Popen([sys.executable, "-I", "-c", STALL, mcp_pid, "partial"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as process:
        client = MCP["Client"](process, timeout=TIMEOUT)
        expect_timeout("MCP initialize", lambda: client.send("initialize"))
        assert process.returncode < 0
        check_reaped(mcp_pid)

    cli_pid = work / "cli.pid"

    def command(operation):
        return [sys.executable, "-I", "-c", STALL, cli_pid, operation]

    expect_timeout("catalog search", lambda: MCP["cli"](command, "search", {}, timeout=TIMEOUT))
    check_reaped(cli_pid)

print("Partial MCP line and stalled catalog CLI both timed out and were reaped")
