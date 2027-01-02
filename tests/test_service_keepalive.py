"""A connection is reused only when nothing can be read as a request that wasn't meant as one."""

import http.client
import json
import socket
import threading
import time

import pytest

from marshal_ai import service as service_module
from test_service import GOOD, HR, SUPPORT, closed_by_server, make, request_bytes, running


def read_reply(conn) -> tuple[int, bytes, bytes]:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        assert chunk, "closed before a reply"
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    length = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
    while len(body) < length:
        body += conn.recv(65536)
    return int(head.split()[1]), head, body


@pytest.fixture
def served(tmp_path):
    service, sink, _ = make(tmp_path)
    with running(service) as port:
        yield port, sink


def connect(port):
    return socket.create_connection(("127.0.0.1", port), timeout=5)


def test_three_requests_share_a_connection(served):
    port, sink = served
    with connect(port) as conn:
        for _ in range(3):
            conn.sendall(request_bytes(GOOD))
            status, head, _ = read_reply(conn)
            assert status == 200 and b"Connection: close" not in head
    assert len(sink.all_entries()) == 3


@pytest.mark.parametrize("request_data", [
    request_bytes(GOOD, "Connection: close"),
    request_bytes(GOOD).replace(b"HTTP/1.1", b"HTTP/1.0"),
    request_bytes(GOOD, "Connection: keep-alive").replace(b"HTTP/1.1", b"HTTP/1.0"),
    request_bytes(GOOD, "Transfer-Encoding : chunked"),  # the stdlib parser would just drop this
    request_bytes(GOOD, "X-A: a\rX-B: b"),
    request_bytes(GOOD, "X-A: a\nX-B: b"),
    request_bytes(GOOD, "X-A: a", " folded"),
    request_bytes(GOOD, "no colon"),
    request_bytes(GOOD) + request_bytes(GOOD),  # pipelined, or smuggled
    request_bytes(GOOD) + b"x",
    request_bytes(GOOD, length=str(len(GOOD) - 1)),
    request_bytes(b"{", length="1"),
])
def test_anything_unusual_closes_the_connection_after_one_reply(served, request_data):
    port, sink = served
    with connect(port) as conn:
        conn.sendall(request_data)
        data = b""
        try:
            while chunk := conn.recv(65536):
                data += chunk
        except ConnectionError:
            pass
    assert data.count(b"HTTP/1.") <= 1
    assert len(sink.all_entries()) <= 1


def test_the_token_is_checked_on_every_request(served):
    port, sink = served
    with connect(port) as conn:
        conn.sendall(request_bytes(GOOD))
        assert read_reply(conn)[0] == 200
        conn.sendall(request_bytes(GOOD).replace(SUPPORT.encode(), b"wrong"))
        assert read_reply(conn)[0] == 401
        assert closed_by_server(conn, 3)
    assert len(sink.all_entries()) == 1
    with connect(port) as conn:  # another client's token on a kept connection acts as that client only
        conn.sendall(request_bytes(GOOD))
        assert read_reply(conn)[0] == 200
        conn.sendall(request_bytes(GOOD).replace(SUPPORT.encode(), HR.encode()))
        assert read_reply(conn)[0] == 403


def test_a_continue_is_never_sent_before_the_token_is_checked(served):
    with connect(served[0]) as conn:
        conn.sendall(request_bytes(GOOD, "Expect: 100-continue")[: -len(GOOD)].replace(SUPPORT.encode(), b"no"))
        assert read_reply(conn)[0] == 401


def test_a_kept_connection_has_the_short_deadline_and_holds_no_request_slot(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "HEADER_TIMEOUT_SECONDS", 1.0)
    monkeypatch.setattr(service_module, "MAX_CONNECTIONS", 1)
    service, _, _ = make(tmp_path)
    with running(service) as port, connect(port) as first, connect(port) as second:
        for conn in (first, second, first):
            conn.sendall(request_bytes(GOOD))
            assert read_reply(conn)[0] == 200
        assert closed_by_server(first, 4) and closed_by_server(second, 4)


def test_kept_connections_count_against_the_idle_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "MAX_PENDING", 2)
    monkeypatch.setattr(service_module, "HEADER_TIMEOUT_SECONDS", 30.0)
    service, _, _ = make(tmp_path)
    with running(service) as port:
        held = []
        try:
            for _ in range(3):
                held.append(conn := connect(port))  # one at a time: each is answered before the next arrives
                conn.sendall(request_bytes(GOOD))
                assert read_reply(conn)[0] == 200
            assert closed_by_server(held[0], 2) and not closed_by_server(held[2], 0.2)
        finally:
            for conn in held:
                conn.close()


def test_a_busy_client_cannot_keep_the_server_from_closing(tmp_path):
    service, _, _ = make(tmp_path)
    server = service.serve(port=0)
    serving = threading.Thread(target=server.serve_forever)
    serving.start()
    done = threading.Event()

    def hammer():
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        try:
            while not done.is_set():
                conn.request("POST", "/v1/tools/authorize", json.dumps(json.loads(GOOD)),
                             {"Authorization": f"Bearer {SUPPORT}"})
                conn.getresponse().read()
        except (OSError, http.client.HTTPException):
            pass

    client = threading.Thread(target=hammer)
    client.start()
    time.sleep(0.3)
    started = time.monotonic()
    server.shutdown()
    server.server_close()
    took = time.monotonic() - started
    done.set()
    client.join()
    serving.join()
    assert took < 5
