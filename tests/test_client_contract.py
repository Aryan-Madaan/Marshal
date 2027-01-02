"""The contract other languages are tested against, run here over plain HTTP so it can't drift from the service."""

import http.client
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest

HERE = Path(__file__).parent.parent / "clients" / "conformance"
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
PATHS = {
    "authorize": "/v1/tools/authorize", "checkResult": "/v1/tools/result", "resolveModel": "/v1/models/resolve",
    "reportUsage": "/v1/models/usage", "reportModel": "/v1/models/outcome",
}


@pytest.fixture(scope="module")
def server():
    process = subprocess.Popen([sys.executable, str(HERE / "server.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        yield json.loads(process.stdout.readline())
    finally:
        process.stdin.close()
        assert process.wait(20) == 0


def post(server, call, body):
    conn = http.client.HTTPConnection(urlsplit(server["url"]).netloc, timeout=10)
    conn.request("POST", PATHS[call], json.dumps(body), {"Authorization": f"Bearer {server['token']}"})
    response = conn.getresponse()
    return response.status, json.loads(response.read())


def test_calls(server):
    for case in CASES["calls"]:
        expect = dict(case["expect"])
        outcome = expect.pop("outcome")
        status, answer = post(server, case["call"], case["args"])
        got = "unavailable" if status != 200 else answer.get("decision", "recorded" if answer.get("recorded") else None)
        assert got == outcome, case["name"]
        if "has" in expect:
            assert answer[expect.pop("has")]
        if "same" in expect:
            key = expect.pop("same")
            assert post(server, case["call"], {**case["args"], **case["repeat"]})[1][key] == answer[key]
        for key, value in expect.items():
            assert answer[key] == value, case["name"]


def test_results_are_checked(server):
    key = "AKIA" + "EXAMPLEKEYABCDEF"
    status, answer = post(server, "checkResult", {
        "principal": "test/a", "tool": "search", "arguments": {}, "result": {"note": key}})
    assert status == 200 and key not in json.dumps(answer)
    assert post(server, "checkResult", {"principal": "test/a", "tool": "search", "arguments": {}})[0] == 400


def test_every_listed_fault_exists(server):
    sys.path.insert(0, str(HERE))
    try:
        from server import FAULTS
    finally:
        sys.path.remove(str(HERE))
    assert list(FAULTS) == CASES["faults"]["paths"]
