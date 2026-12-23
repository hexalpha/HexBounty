#!/usr/bin/env python3
"""Shared, dependency-free helpers for the GLM integration checks."""

import json
import os
import socket
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen


class APIError(RuntimeError):
    pass


def settings(args):
    base_url = (args.base_url or os.environ.get("LLM_SERVER_URL", "")).strip()
    key = os.environ.get("LLM_SERVER_KEY", "")
    model = (args.model or os.environ.get("LLM_SERVER_MODEL", "glm-47-flash")).strip()
    if not base_url:
        raise APIError("set --base-url or LLM_SERVER_URL")
    if not key:
        raise APIError("set LLM_SERVER_KEY in the environment")
    if not model:
        raise APIError("set --model or LLM_SERVER_MODEL")

    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise APIError("base URL must be an absolute HTTP(S) URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise APIError("base URL must not contain credentials, a query, or a fragment")
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        if not args.allow_insecure_http:
            raise APIError("remote HTTP is not encrypted; use HTTPS or --allow-insecure-http on a trusted network")
        print("WARNING: remote HTTP is enabled; API traffic, including the key, is unencrypted")

    return base_url.rstrip("/"), key, model


def api_url(base_url, path):
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


def health_url(base_url):
    parsed = urlsplit(base_url)
    path = parsed.path.rstrip("/")
    if path.endswith("/v1"):
        path = path[:-3].rstrip("/")
    return urlunsplit((parsed.scheme, parsed.netloc, f"{path}/health", "", ""))


def request(base_url, path, key, payload=None, timeout=600):
    headers = {"Accept": "application/json"}
    data = None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    target = base_url if not path else api_url(base_url, path)
    req = Request(target, data=data, headers=headers)
    try:
        with urlopen(req, timeout=timeout, context=ssl.create_default_context()) as response:
            body = response.read()
            status = response.status
    except HTTPError as exc:
        status = exc.code
        body = exc.read()
    except (TimeoutError, socket.timeout) as exc:
        raise APIError("request timed out") from exc
    except URLError as exc:
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise APIError("request timed out") from exc
        raise APIError(f"network request failed ({type(reason).__name__})") from exc
    except OSError as exc:
        raise APIError(f"network request failed ({type(exc).__name__})") from exc

    if not body:
        return status, {}
    try:
        return status, json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return status, body.decode("utf-8", errors="replace")


def require_ok(status, body, endpoint):
    if status < 200 or status >= 300:
        raise APIError(f"{endpoint} returned HTTP {status}")
    if not isinstance(body, dict):
        raise APIError(f"{endpoint} returned a non-JSON response")


def assistant_text(body):
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return ""
    message = choices[0].get("message", {})
    if not isinstance(message, dict):
        return ""
    content = message.get("content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            item.get("text", "")
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        )
    return ""
