"""A made-up model provider for the gateway tests: OpenAI, Anthropic and
Gemini shapes, plus ways of misbehaving chosen by the prompt."""

from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway_fakes import FAKE_KEY

USAGE = {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}


class Provider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args: object) -> None:
        pass

    def reply(self, status: int, body: object, headers: "dict[str, str] | None" = None) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", "x-request-id": "r1",
                            "Set-Cookie": "a=b", **(headers or {})}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def events(self, events: "list[tuple[str | None, object]]", cut: bool, pause: float) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for number, (name, data) in enumerate(events):
            text = (f"event: {name}\n" if name else "") + "data: " + (
                data if isinstance(data, str) else json.dumps(data)) + "\n\n"
            chunk = text.encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            self.wfile.flush()
            if number == 1:
                if cut:
                    self.close_connection = True
                    return
                time.sleep(pause)
        self.wfile.write(b"0\r\n\r\n")

    def do_GET(self) -> None:
        self.server.seen.append((self.path, dict(self.headers), None))
        self.reply(200, {"object": "list", "data": []})

    def do_POST(self) -> None:
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        body = json.loads(raw)
        self.server.seen.append((self.path, dict(self.headers), body))
        self.server.ports.append(self.client_address[1])
        said = raw.decode()
        cut, pause = "CUT" in said, 1.5 if "SLOW" in said else 0.0
        if "REDIRECT" in said:
            return self.reply(307, {}, {"Location": "http://evil.example/steal"})
        if "KEYBAD" in said:
            return self.reply(401, {"error": {"message": "Incorrect API key provided: real-op***alue"}})
        if "BUSY" in said:
            return self.reply(429, {"error": {"message": "slow down"}}, {"x-should-retry": "false"})
        stream = body.get("stream") or "streamGenerateContent" in self.path
        path = self.path.split("?")[0]
        if path == "/v1/chat/completions" and stream:
            base = {"id": "c", "object": "chat.completion.chunk", "created": 0, "model": body["model"]}
            events = [(None, {**base, "choices": [{"index": 0, "delta": {"content": word}, "finish_reason": None}]})
                      for word in ("Hello", " there")]
            events.append((None, {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}))
            if (body.get("stream_options") or {}).get("include_usage"):
                events.append((None, {**base, "choices": [], "usage": USAGE}))
            return self.events([*events, (None, "[DONE]")], cut, pause)
        if path == "/v1/chat/completions":
            return self.reply(200, {"id": "c", "object": "chat.completion", "created": 0, "model": body["model"],
                                    "choices": [{"index": 0, "finish_reason": "stop", "message": {
                                        "role": "assistant", "content": FAKE_KEY if "TELL" in said else "Hi"}}],
                                    "usage": USAGE})
        if path == "/v1/responses":
            done = {"id": "r", "object": "response", "created_at": 0, "model": body["model"], "status": "completed",
                    "output": [], "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
                    "usage": {"input_tokens": 5, "output_tokens": 3, "total_tokens": 8,
                              "input_tokens_details": {"cached_tokens": 0},
                              "output_tokens_details": {"reasoning_tokens": 0}}}
            if stream:
                return self.events([("response.created", {"type": "response.created", "response": done}),
                                    ("response.completed", {"type": "response.completed", "response": done})],
                                   cut, pause)
            return self.reply(200, done)
        if path == "/v1/embeddings":
            return self.reply(200, {"object": "list", "model": body["model"], "usage": {
                "prompt_tokens": 4, "total_tokens": 4},
                "data": [{"object": "embedding", "index": 0, "embedding": [0.5]}]})
        if path == "/v1/messages/count_tokens":
            return self.reply(200, {"input_tokens": 9})
        if path == "/v1/messages":
            message = {"id": "m", "type": "message", "role": "assistant", "model": body["model"],
                       "content": [], "stop_reason": None, "stop_sequence": None,
                       "usage": {"input_tokens": 12, "output_tokens": 1, "cache_read_input_tokens": 3}}
            if stream:
                return self.events([
                    ("message_start", {"type": "message_start", "message": message}),
                    ("content_block_start", {"type": "content_block_start", "index": 0,
                                             "content_block": {"type": "text", "text": ""}}),
                    ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                             "delta": {"type": "text_delta", "text": "Bonjour"}}),
                    ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                    ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                       "usage": {"output_tokens": 6}}),
                    ("message_stop", {"type": "message_stop"})], cut, pause)
            return self.reply(200, {**message, "content": [{"type": "text", "text": "Bonjour"}],
                                    "stop_reason": "end_turn"})
        if "/models/" in path and ":" in path:
            answer = {"candidates": [{"content": {"role": "model", "parts": [{"text": "Hallo"}]},
                                      "finishReason": "STOP"}],
                      "usageMetadata": {"promptTokenCount": 8, "candidatesTokenCount": 2, "thoughtsTokenCount": 1}}
            if stream:
                first = {"candidates": [{"content": {"role": "model", "parts": [{"text": "Hal"}]}}]}
                return self.events([(None, first), (None, answer)], cut, pause)
            if "Embed" in path:
                return self.reply(200, {"embeddings": [{"values": [0.5]}]})
            return self.reply(200, answer)
        self.reply(404, {})


@contextlib.contextmanager
def provider():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    server.seen, server.ports, server.daemon_threads = [], [], True
    server.handle_error = lambda *args: None
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def send(port: int, raw: bytes, timeout: float = 20) -> bytes:
    """Bytes as given, and everything that comes back."""
    with socket.create_connection(("127.0.0.1", port), timeout) as connection:
        connection.sendall(raw)
        received = b""
        with contextlib.suppress(OSError):
            while chunk := connection.recv(65536):
                received += chunk
    return received
