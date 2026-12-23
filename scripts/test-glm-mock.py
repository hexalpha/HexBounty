#!/usr/bin/env python3
"""Exercise the GLM validation scripts against a local protocol mock only."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent.parent
MOCK_KEY = "hexbounty-local-mock-key"
MODEL = "glm-47-flash"


class MockHandler(BaseHTTPRequestHandler):
    def _send_json(self, status, body):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _authorized(self):
        if self.headers.get("Authorization") == f"Bearer {MOCK_KEY}":
            return True
        self._send_json(401, {"error": {"message": "unauthorized"}})
        return False

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/health":
            self._send_json(200, {"status": "ok"})
        elif path == "/v1/models":
            if self._authorized():
                self._send_json(200, {"data": [{"id": MODEL, "object": "model"}]})
        else:
            self._send_json(404, {"error": {"message": "not found"}})

    def do_POST(self):
        if urlsplit(self.path).path != "/v1/chat/completions":
            self._send_json(404, {"error": {"message": "not found"}})
            return
        if not self._authorized():
            return

        try:
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"error": {"message": "invalid JSON"}})
            return

        if payload.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            for event in (
                {"choices": [{"delta": {"content": "The "}}]},
                {"choices": [{"delta": {"content": "mock stream works."}}]},
            ):
                self.wfile.write(f"data: {json.dumps(event)}\n\n".encode("utf-8"))
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            return

        if payload.get("response_format", {}).get("type") == "json_object":
            content = json.dumps({"status": "ready"})
            self._send_json(200, {"choices": [{"message": {"role": "assistant", "content": content}}]})
            return

        if payload.get("tools"):
            self._send_json(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "mock-call-1",
                                        "type": "function",
                                        "function": {
                                            "name": "get_system_time",
                                            "arguments": "{}",
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                },
            )
            return

        messages = payload.get("messages", [])
        last_message = messages[-1].get("content", "") if messages else ""
        content = (
            "BLUE ORCHID"
            if "exact phrase" in last_message.lower()
            else "The mock assistant produced a test response."
        )
        self._send_json(
            200,
            {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}]},
        )

    def log_message(self, _format, *_args):
        return


def run_script(script, env):
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"{script} exited {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    env = os.environ.copy()
    env.update(
        {
            "LLM_SERVER_URL": f"http://127.0.0.1:{server.server_port}/v1",
            "LLM_SERVER_KEY": MOCK_KEY,
            "LLM_SERVER_MODEL": MODEL,
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    try:
        run_script("check-glm-api.py", env)
        print("MOCK PASS: API validator, auth rejection, streaming, multi-turn, and local transport errors")
        run_script("test-glm-tools.py", env)
        print("MOCK PASS: JSON response shape and structured tool-call validation")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)
    print("No external endpoint, Colab runtime, model inference, or persistent credentials were used.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError) as exc:
        print(f"MOCK FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
