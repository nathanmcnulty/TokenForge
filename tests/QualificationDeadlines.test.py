"""Exercise qualification deadlines with disposable local child processes."""
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch


TESTS = Path(__file__).resolve().parent
MCP = runpy.run_path(str(TESTS / "PublishedCatalogMcp.test.py"))
TIMEOUT = 1

STALL = """
import sys
import time

if sys.argv[1] == "partial":
    assert sys.stdin.readline()
    print('{"jsonrpc":', end="", flush=True)
if sys.argv[1] in ("partial", "blocked"):
    print("ready", file=sys.stderr, flush=True)
time.sleep(30)
"""


def expect_timeout(label, invoke):
    try:
        invoke()
    except TimeoutError as error:
        assert str(error) == f"{label} timed out after {TIMEOUT}s", error
    else:
        raise AssertionError(f"{label} returned without a timeout")


def check_reaped(process):
    # Inspect the state set by the deadline handler before context cleanup or poll().
    assert process.returncode is not None and process.returncode != 0, process.returncode


def check_mcp(mode, method, **options):
    with subprocess.Popen([sys.executable, "-I", "-c", STALL, mode],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, bufsize=0) as process:
        if mode == "blocked":
            assert process.stderr.readline().strip() == b"ready"
        client = MCP["Client"](process, timeout=TIMEOUT)
        expect_timeout(f"MCP {method}", lambda: client.send(method, **options))
        check_reaped(process)
        if mode == "partial":
            assert process.stderr.readline().strip() == b"ready"


check_mcp("partial", "initialize")
# The child never reads stdin, and the notification exceeds the pipe capacity.
check_mcp("blocked", "notifications/initialized", params={"padding": "x" * (4 * 1024 * 1024)},
          notification=True)


def command(operation):
    return [sys.executable, "-I", "-c", STALL, operation]


processes = []
spawn = subprocess.Popen


def capture_process(*args, **kwargs):
    process = spawn(*args, **kwargs)
    processes.append(process)
    return process


with patch.object(subprocess, "Popen", side_effect=capture_process):
    expect_timeout("catalog search", lambda: MCP["cli"](command, "search", {}, timeout=TIMEOUT))
process, = processes
check_reaped(process)

print("Partial MCP response, blocked MCP write, and stalled catalog CLI all timed out and were reaped")
