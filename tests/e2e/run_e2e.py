"""End-to-end check for free-limit-fallback with a real OpenCode binary.

This is not part of the gate: it needs an installed OpenCode 2.x and starts a
private local stub provider. Run it manually after changing the plugin:

    python tests/e2e/run_e2e.py

Environment:
  OPENCODE_BIN   path to the opencode executable (default: found in PATH)
  KEEP_SANDBOX   set to 1 to keep the temporary sandbox for inspection

The script verifies:
  1. a free-model quota error switches the session to the paid model and retries;
  2. the fallback is recorded in the state file;
  3. after a simulated day change and a restored free quota the next prompt
     switches the session back to the free model;
  4. on the same day the session stays on the paid model (no repeated switch).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OPENCODE = os.environ.get("OPENCODE_BIN") or shutil.which("opencode")

BASE = ""
CONFIG = ""
DATA = ""
STATE = ""
CACHE = ""
PROJ = ""
PLUGINS = ""
LOG = ""
STATE_FILE = ""
REQ_LOG = ""
DB = ""


def layout(base: str) -> None:
    global BASE, CONFIG, DATA, STATE, CACHE, PROJ, PLUGINS, LOG, STATE_FILE, REQ_LOG, DB
    BASE = base
    CONFIG = os.path.join(BASE, "config", "opencode")
    DATA = os.path.join(BASE, "data", "opencode")
    STATE = os.path.join(BASE, "state", "opencode")
    CACHE = os.path.join(BASE, "cache", "opencode")
    PROJ = os.path.join(BASE, "proj")
    PLUGINS = os.path.join(CONFIG, "plugins")
    LOG = os.path.join(STATE, "free-limit-fallback.log")
    STATE_FILE = os.path.join(STATE, "free-limit-fallback.state.json")
    REQ_LOG = os.path.join(BASE, "requests.log")
    DB = os.path.join(DATA, "opencode.db")


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def reset() -> None:
    if os.path.isdir(BASE):
        shutil.rmtree(BASE)
    for directory in (PLUGINS, PROJ, STATE, CACHE):
        os.makedirs(directory, exist_ok=True)


def write_provider_config(port: int) -> None:
    config = {
        "$schema": "https://opencode.ai/config.json",
        "update": "notify",
        "providers": {
            "stubfree": {
                "package": "@opencode/ai/providers/openai-compatible",
                "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": "stub"},
                "models": {"free": {"capabilities": {"tools": True, "input": ["text"], "output": ["text"]}}},
            },
            "stubpaid": {
                "package": "@opencode/ai/providers/openai-compatible",
                "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": "stub"},
                "models": {"paid": {"capabilities": {"tools": True, "input": ["text"], "output": ["text"]}}},
            },
        },
    }
    with open(os.path.join(CONFIG, "opencode.json"), "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)


def write_routes() -> None:
    with open(os.path.join(PLUGINS, "free-limit-fallback.routes.json"), "w", encoding="utf-8") as handle:
        json.dump({"switchBack": True, "routes": {"stubfree/free": "stubpaid/paid"}}, handle, indent=2)
    shutil.copy2(os.path.join(REPO, "free-limit-fallback.ts"), os.path.join(PLUGINS, "free-limit-fallback.ts"))


def env() -> dict:
    result = dict(os.environ)
    result["XDG_CONFIG_HOME"] = os.path.join(BASE, "config")
    result["XDG_DATA_HOME"] = os.path.join(BASE, "data")
    result["XDG_STATE_HOME"] = os.path.join(BASE, "state")
    result["XDG_CACHE_HOME"] = os.path.join(BASE, "cache")
    result["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
    return result


def run(args: list[str], timeout: int = 240) -> subprocess.CompletedProcess:
    return subprocess.run(
        [OPENCODE, "--standalone", *args],
        cwd=PROJ,
        env=env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def wait_port(port: int, deadline: float = 30) -> bool:
    end = time.time() + deadline
    while time.time() < end:
        try:
            sock = socket.create_connection(("127.0.0.1", port), 1)
            sock.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def db_sessions() -> list[tuple]:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        return list(con.execute("select id, model, title from session_v2 order by time_created"))
    finally:
        con.close()


def req_lines() -> list[dict]:
    if not os.path.exists(REQ_LOG):
        return []
    with open(REQ_LOG, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def main() -> int:
    if not OPENCODE:
        print("SKIP: opencode not found; set OPENCODE_BIN or install OpenCode 2.x")
        return 2

    layout(tempfile.mkdtemp(prefix="fallback-e2e-"))
    print(f"sandbox: {BASE}")
    reset()
    port = free_port()
    write_provider_config(port)
    write_routes()

    server = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "stub_server.py"), BASE, str(port)])
    try:
        assert wait_port(port), "stub server did not start"
        print(f"stub on {port}")

        first = run(["run", "-m", "stubfree/free", "Reply with exactly: OK"])
        print("=== first run rc", first.returncode)
        print(first.stdout[-800:])

        sessions = db_sessions()
        assert sessions, "no session created"
        sid, model, _title = sessions[-1]
        print("sid:", sid, "model:", model)

        print("requests:", req_lines())
        assert any(item["model"] == "paid" for item in req_lines()), "paid model was not used"

        with open(STATE_FILE, encoding="utf-8") as handle:
            state = json.load(handle)
        print("state:", json.dumps(state, indent=2))
        assert sid in state["fallbacks"], "fallback was not recorded"
        record = state["fallbacks"][sid]
        assert record["from"] == {"providerID": "stubfree", "id": "free"}, record
        assert record["to"]["providerID"] == "stubpaid", record

        # Simulate the next local day and a restored free quota.
        record["at"] = record["at"] - 24 * 3600 * 1000
        record.pop("triedAt", None)
        record.pop("tries", None)
        with open(STATE_FILE, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2)
        open(os.path.join(BASE, "free_ok"), "w").close()

        before = len(req_lines())
        second = run(["run", "-s", sid, "Reply with exactly: OK"])
        print("=== second run rc", second.returncode)
        print(second.stdout[-800:])
        new_requests = req_lines()[before:]
        print("second requests:", new_requests)

        assert "FREE" in second.stdout, "switch-back did not reach the free model"
        assert new_requests and new_requests[0]["model"] == "free", new_requests
        assert not any(item["model"] == "paid" for item in new_requests), "paid model used after switch-back"

        sessions = db_sessions()
        model_after = json.loads(sessions[-1][1])
        assert model_after == {"providerID": "stubfree", "id": "free"}, model_after

        print("=== plugin log")
        with open(LOG, encoding="utf-8") as handle:
            print(handle.read())
        assert "switch-back session=" in open(LOG, encoding="utf-8").read(), "switch-back not logged"

        # Same day must not switch back again.
        write_routes()
        with open(STATE_FILE, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "fallbacks": {sid: {
                "from": {"providerID": "stubfree", "id": "free"},
                "to": {"providerID": "stubpaid", "id": "paid"},
                "at": int(time.time() * 1000),
            }}}, handle, indent=2)
        con = sqlite3.connect(DB)
        con.execute("update session_v2 set model=? where id=?",
                    (json.dumps({"providerID": "stubpaid", "id": "paid"}), sid))
        con.commit()
        con.close()
        before = len(req_lines())
        third = run(["run", "-s", sid, "Reply with exactly: OK"])
        print("=== third run (same day) rc", third.returncode)
        third_requests = req_lines()[before:]
        print("third requests:", third_requests)
        assert any(item["model"] == "paid" for item in third_requests), "same-day run should stay on paid"

        print("\nALL CHECKS PASSED")
        return 0
    finally:
        server.terminate()
        try:
            server.wait(5)
        except Exception:
            server.kill()
        if os.environ.get("KEEP_SANDBOX") != "1" and os.path.isdir(BASE):
            shutil.rmtree(BASE, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
