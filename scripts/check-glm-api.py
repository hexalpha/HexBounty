#!/usr/bin/env python3
"""Check a live, authenticated OpenAI-compatible GLM endpoint."""

import argparse
import json
import secrets
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from urllib.error import URLError
from urllib.request import Request, urlopen

from glm_api import APIError, assistant_text, health_url, request, require_ok, settings


def check(name, operation, failures):
    try:
        operation()
        print(f"PASS {name}")
    except Exception as exc:
        failures.append(name)
        print(f"FAIL {name}: {exc}")


def check_http_errors(base_url, key, timeout):
    status, _ = request(
        base_url,
        "/models",
        f"hexbounty-invalid-{secrets.token_hex(12)}",
        timeout=timeout,
    )
    if status not in (401, 403):
        raise APIError(f"invalid API key was not rejected (HTTP {status})")


def check_local_transport_errors():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    unused_port = sock.getsockname()[1]
    sock.close()
    try:
        with urlopen(f"http://127.0.0.1:{unused_port}/", timeout=1):
            raise APIError("an unused local port unexpectedly accepted a connection")
    except URLError as exc:
        if not isinstance(exc.reason, ConnectionRefusedError):
            raise APIError("connection to the unused local port failed unexpectedly") from exc
    except ConnectionRefusedError:
        pass

    class DelayedHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(0.5)
            try:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
            except BrokenPipeError:
                pass

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), DelayedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        try:
            with urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=0.05):
                raise APIError("delayed local response unexpectedly beat the timeout")
        except (TimeoutError, socket.timeout):
            pass
        except URLError as exc:
            if not isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise APIError("delayed local response failed for a reason other than timeout") from exc
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", help="OpenAI-compatible base URL; defaults to LLM_SERVER_URL")
    parser.add_argument("--model", help="model alias; defaults to LLM_SERVER_MODEL or glm-47-flash")
    parser.add_argument("--timeout", type=float, default=600, help="request timeout in seconds (default: 600)")
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="allow an unencrypted non-loopback endpoint (not recommended)",
    )
    args = parser.parse_args()
    try:
        base_url, key, model = settings(args)
    except APIError as exc:
        parser.error(str(exc))

    failures = []

    def health():
        status, _ = request(health_url(base_url), "", key, timeout=args.timeout)
        if status != 200:
            raise APIError(f"/health returned HTTP {status}")
        if base_url.startswith("https://"):
            print("PASS TLS certificate validated by Python's default trust store")
        elif urlsplit(base_url).hostname in ("localhost", "127.0.0.1", "::1"):
            print("PASS local loopback HTTP endpoint")
        else:
            print("WARN remote endpoint uses unencrypted HTTP")

    check("health endpoint", health, failures)

    models_body = {}

    def models():
        nonlocal models_body
        status, models_body = request(base_url, "/models", key, timeout=args.timeout)
        require_ok(status, models_body, "/models")
        entries = models_body.get("data")
        if not isinstance(entries, list):
            raise APIError("/models response has no data array")
        available = [entry.get("id") for entry in entries if isinstance(entry, dict)]
        if model not in available:
            raise APIError(f"model alias {model!r} was not returned by /models")

    check("authenticated /models and model alias", models, failures)

    def chat():
        status, body = request(
            base_url,
            "/chat/completions",
            key,
            {
                "model": model,
                "messages": [
                    {"role": "user", "content": "Reply with ready and one short sentence."}
                ],
                "max_tokens": 128,
                "temperature": 0.1,
            },
            timeout=args.timeout,
        )
        require_ok(status, body, "/chat/completions")
        if len(assistant_text(body).strip()) < 5:
            raise APIError("completion contained no meaningful assistant text")

    check("chat completion", chat, failures)

    def multi_turn():
        status, body = request(
            base_url,
            "/chat/completions",
            key,
            {
                "model": model,
                "messages": [
                    {"role": "user", "content": "Remember this phrase: BLUE ORCHID. Reply briefly."},
                    {"role": "assistant", "content": "BLUE ORCHID"},
                    {"role": "user", "content": "What exact phrase did I ask you to remember?"},
                ],
                "max_tokens": 64,
                "temperature": 0,
            },
            timeout=args.timeout,
        )
        require_ok(status, body, "/chat/completions multi-turn")
        if "blue orchid" not in assistant_text(body).lower():
            raise APIError("assistant did not retain the short conversation context")

    check("multi-turn conversation", multi_turn, failures)

    def streaming():
        payload = json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": "Say the word stream, then one short sentence."}],
            "max_tokens": 96,
            "stream": True,
        }).encode("utf-8")
        req = Request(
            f"{base_url}/chat/completions",
            data=payload,
            headers={
                "Accept": "text/event-stream",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
        )
        collected = []
        saw_done = False
        try:
            with urlopen(req, timeout=args.timeout, context=ssl.create_default_context()) as response:
                if response.status != 200:
                    raise APIError(f"stream request returned HTTP {response.status}")
                for raw_line in response:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        saw_done = True
                        break
                    chunk = json.loads(data)
                    choices = chunk.get("choices", [])
                    if choices and isinstance(choices[0], dict):
                        delta = choices[0].get("delta", {})
                        if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                            collected.append(delta["content"])
        except Exception as exc:
            if isinstance(exc, APIError):
                raise
            raise APIError(f"stream request failed ({type(exc).__name__})") from exc
        if not saw_done:
            raise APIError("stream did not end with the [DONE] event")
        if not "".join(collected).strip():
            raise APIError("stream contained no assistant text")

    check("streaming response", streaming, failures)

    check("HTTP client timeout and unavailable-endpoint handling (local tests)",
          check_local_transport_errors, failures)
    check("invalid API key rejected by live endpoint",
          lambda: check_http_errors(base_url, key, args.timeout), failures)

    if failures:
        print(f"\n{len(failures)} check(s) failed: {', '.join(failures)}")
        return 1
    print("\nAll GLM API checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
