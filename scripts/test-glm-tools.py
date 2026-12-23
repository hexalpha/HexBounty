#!/usr/bin/env python3
"""Verify JSON-mode output and a structured get_system_time tool call."""

import argparse
import json

from glm_api import APIError, assistant_text, request, require_ok, settings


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

    status, body = request(
        base_url,
        "/chat/completions",
        key,
        {
            "model": model,
            "messages": [
                {"role": "user", "content": 'Return exactly one JSON object with the string field "status" set to "ready".'}
            ],
            "response_format": {"type": "json_object"},
            "max_tokens": 96,
            "temperature": 0,
        },
        timeout=args.timeout,
    )
    require_ok(status, body, "JSON-mode /chat/completions")
    try:
        parsed = json.loads(assistant_text(body))
    except json.JSONDecodeError as exc:
        raise APIError("JSON-mode response was not valid JSON") from exc
    if not isinstance(parsed, dict) or parsed.get("status") != "ready":
        raise APIError('JSON-mode response did not contain {"status":"ready"}')
    print("PASS structured JSON response")

    status, body = request(
        base_url,
        "/chat/completions",
        key,
        {
            "model": model,
            "messages": [
                {"role": "user", "content": "Call get_system_time now. Do not answer in prose."}
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "get_system_time",
                        "description": "Return the current system time. This test only checks the structured request and does not execute the function.",
                        "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
                    },
                }
            ],
            "tool_choice": "required",
            "max_tokens": 128,
            "temperature": 0,
        },
        timeout=args.timeout,
    )
    require_ok(status, body, "tool-call /chat/completions")
    choices = body.get("choices", [])
    message = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
    calls = message.get("tool_calls", []) if isinstance(message, dict) else []
    if not isinstance(calls, list) or not calls:
        raise APIError("response had no structured tool_calls (prose is not a tool call)")

    matching_calls = []
    for call in calls:
        if not isinstance(call, dict):
            continue
        function = call.get("function", {})
        if (
            call.get("type") == "function"
            and isinstance(function, dict)
            and function.get("name") == "get_system_time"
        ):
            matching_calls.append(function)
    if not matching_calls:
        raise APIError("response did not request the get_system_time function")
    try:
        arguments = json.loads(matching_calls[0].get("arguments", ""))
    except (TypeError, json.JSONDecodeError) as exc:
        raise APIError("get_system_time arguments were not valid JSON") from exc
    if not isinstance(arguments, dict) or arguments:
        raise APIError("get_system_time arguments must be an empty JSON object")
    print("PASS structured get_system_time tool call (function not executed)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except APIError as exc:
        print(f"FAIL {exc}")
        raise SystemExit(1)
