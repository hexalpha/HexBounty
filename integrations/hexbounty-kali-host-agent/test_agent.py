import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent
import registry


class HostAgentTests(unittest.TestCase):
    def test_protocol_and_inventory_tools(self):
        init = agent.dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        tools = agent.dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(
            [tool["name"] for tool in tools["result"]["tools"]],
            ["host_status", "tools_discover", "tool_details", "capabilities_discover"],
        )

    def test_discovery_is_paged_and_inventory_only(self):
        result = registry.discover(query="python", limit=3)
        self.assertLessEqual(len(result["tools"]), 3)
        self.assertTrue(
            all(
                item["executionState"] == "not_executable"
                and item["validationState"] == "inventory_only"
                for item in result["tools"]
            )
        )
        self.assertLessEqual(registry.discover(offset=0, limit=1)["total"], 20001)

    def test_discovery_rejects_bad_limits_and_types(self):
        for kwargs in ({"offset": -1}, {"limit": 0}, {"limit": True}, {"query": "x" * 101}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                registry.discover(**kwargs)

    def test_details_rejects_paths_and_never_executes_binary(self):
        with self.assertRaises(ValueError):
            registry.details("../bin/sh")
        details = agent.call("tool_details", {"name": "id"})
        self.assertTrue(details["installed"])
        self.assertEqual(details["executionState"], "not_executable")

    def test_unknown_execution_surface_is_not_exposed(self):
        result = agent.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "run_safe_tool", "arguments": {"adapter": "nmap"}},
            }
        )
        self.assertTrue(result["result"]["isError"])

    def test_malformed_call_does_not_prevent_later_valid_call(self):
        malformed = agent.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "tools_discover",
                    "arguments": {"offset": True},
                },
            }
        )
        self.assertTrue(malformed["result"]["isError"])
        recovered = agent.dispatch(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "tool_details", "arguments": {"name": "missing-tool"}},
            }
        )
        self.assertEqual(
            json.loads(recovered["result"]["content"][0]["text"]),
            {"name": "missing-tool", "installed": False},
        )

    def test_stdio_protocol_and_host_status(self):
        if os.geteuid() == 0:
            self.skipTest("agent intentionally rejects root")
        payload = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "host_status", "arguments": {}},
            },
        ]
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("agent.py"))],
            input="\n".join(map(json.dumps, payload)) + "\n",
            text=True,
            capture_output=True,
            timeout=15,
            check=True,
        )
        messages = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(messages), 3)
        status = json.loads(messages[-1]["result"]["content"][0]["text"])
        self.assertEqual(status["effectiveUid"], os.geteuid())
        self.assertFalse(status["isRoot"])


if __name__ == "__main__":
    unittest.main()
