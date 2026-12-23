#!/usr/bin/python3
"""Unprivileged MCP server exposing host status and read-only inventory metadata."""

from __future__ import annotations

import json
import os
import platform
import sys

import registry


NAME = "hexbounty-kali-host-agent"
VERSION = "0.2.0"
PROTOCOL = "2025-06-18"
MAX_INPUT_BYTES = 65536

TOOLS = [
    {
        "name": "host_status",
        "description": "Return local process identity and OS status.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "tools_discover",
        "description": "Search a bounded, read-only inventory of trusted system executables. Discovery does not grant execution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "maxLength": 100},
                "offset": {"type": "integer", "minimum": 0, "maximum": 20000},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "tool_details",
        "description": "Return path and package metadata for an installed executable; never runs that executable.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string", "minLength": 1, "maxLength": 100}},
            "required": ["name"],
            "additionalProperties": False,
        },
    },
]


TOOLS.append({'name':'capabilities_discover','description':'Package-aware Kali capability inventory; discovery never grants execution.','inputSchema':{'type':'object','properties':{'query':{'type':'string','maxLength':100},'category':{'type':'string','maxLength':100},'offset':{'type':'integer','minimum':0,'maximum':20000},'limit':{'type':'integer','minimum':1,'maximum':100}},'additionalProperties':False}})

def _validate_arguments(name: str, arguments: object) -> dict:
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be an object")
    spec = next((tool for tool in TOOLS if tool["name"] == name), None)
    if spec is None:
        raise ValueError("unsupported tool")
    schema = spec["inputSchema"]
    properties = schema["properties"]
    if not set(arguments).issubset(properties) or not set(schema.get("required", ())).issubset(arguments):
        raise ValueError("missing or unsupported arguments")
    for key, value in arguments.items():
        field = properties[key]
        if field["type"] == "string" and (
            not isinstance(value, str)
            or len(value) < field.get("minLength", 0)
            or len(value) > field.get("maxLength", 65536)
        ):
            raise ValueError(f"invalid {key}")
        if field["type"] == "integer" and (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < field["minimum"]
            or value > field["maximum"]
        ):
            raise ValueError(f"invalid {key}")
    return arguments


def call(name: str, arguments: object) -> dict:
    args = _validate_arguments(name, arguments)
    if name == "capabilities_discover":
        import capabilities
        return capabilities.discover(**args)
    if name == "host_status":
        uid = os.geteuid()
        release = platform.freedesktop_os_release()
        return {
            "distribution": release.get("PRETTY_NAME", "unknown"),
            "kernel": platform.release(),
            "effectiveUid": uid,
            "isRoot": uid == 0,
            "hostAgentVersion": VERSION,
        }
    if name == "tools_discover":
        return registry.discover(
            args.get("query", ""), args.get("offset", 0), args.get("limit", 50)
        )
    if name == "tool_details":
        return registry.details(args["name"])
    raise ValueError("unsupported tool")


def dispatch(message: object) -> dict | None:
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
    method = message.get("method")
    request_id = message.get("id")
    if isinstance(method, str) and method.startswith("notifications/"):
        return None
    if request_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": PROTOCOL,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": NAME, "version": VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "invalid tool call"}}
        try:
            result = call(params["name"], params.get("arguments", {}))
        except (ValueError, OSError, RuntimeError) as error:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(error)[:300]}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [
                    {"type": "text", "text": json.dumps(result, separators=(",", ":"))}
                ]
            },
        }
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "method not found"}}


def main() -> None:
    if os.geteuid() == 0:
        raise SystemExit("refusing to run host MCP agent as root")
    for raw in sys.stdin.buffer:
        if len(raw) > MAX_INPUT_BYTES:
            continue
        try:
            message = json.loads(raw)
            response = dispatch(message)
        except (ValueError, UnicodeError, json.JSONDecodeError):
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
