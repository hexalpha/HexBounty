from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import urllib.error
from server import Server, Backend
import launcher
import io

class Tests(unittest.TestCase):
    def test_rootless_candidate_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            backend = Backend()
        self.assertEqual(backend.url, "https://127.0.0.1:8547")

    def test_launcher_uses_candidate_certificate_pin(self):
        with patch.dict(os.environ, {}, clear=True):
            launcher.configure()
            self.assertEqual(os.environ["HEXB_MCP_BACKEND_URL"], "https://127.0.0.1:8547")
            self.assertEqual(
                os.environ["HEXB_MCP_CA_FILE"],
                str(Path.home() / ".local/share/hexbounty/phase47/app.crt"),
            )

    def test_incorrect_backend_endpoints_are_rejected(self):
        for endpoint in (
            "http://127.0.0.1:8547",
            "https://example.invalid:8547",
            "https://user@127.0.0.1:8547",
            "https://127.0.0.1:8547/api",
        ):
            with self.subTest(endpoint=endpoint), patch.dict(
                os.environ, {"HEXB_MCP_BACKEND_URL": endpoint}, clear=True
            ):
                with self.assertRaises(ValueError):
                    Backend()

    def test_empty_token_is_rejected_without_backend_request(self):
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            token_file.write_text("")
            token_file.chmod(0o600)
            with patch.dict(
                os.environ,
                {"HEXB_MCP_TOKEN_FILE": str(token_file)},
                clear=True,
            ):
                backend = Backend()
            backend.opener = Mock()
            with self.assertRaisesRegex(ValueError, "HEXB_MCP_TOKEN is required"):
                backend.call("list_runs", {})
            backend.opener.open.assert_not_called()

    def test_http_auth_failure_reports_status_without_response_body(self):
        backend = Backend()
        backend.token = "test-token"
        backend.opener = Mock()
        backend.opener.open.side_effect = urllib.error.HTTPError(
            backend.url, 403, "Forbidden", {}, None
        )
        with self.assertRaisesRegex(ValueError, "backend HTTP 403") as error:
            backend.call("list_runs", {})
        self.assertNotIn("test-token", str(error.exception))

    def test_handshake_process(self):
        messages = [
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}},
            {"jsonrpc":"2.0","method":"notifications/initialized"},
            {"jsonrpc":"2.0","id":2,"method":"tools/list"},
        ]
        process = subprocess.run([sys.executable,str(Path(__file__).with_name("server.py"))],input="\n".join(map(json.dumps,messages))+"\n",text=True,capture_output=True,check=True)
        replies = list(map(json.loads,process.stdout.splitlines()))
        self.assertEqual(replies[0]["result"]["protocolVersion"],"2025-06-18")
        self.assertEqual(len(replies[1]["result"]["tools"]),10)
        self.assertFalse(any("approv" in t["name"] for t in replies[1]["result"]["tools"]))

    def test_authenticated_backend_request(self):
        backend = Backend()
        backend.token = "test-token"
        backend.opener = Mock()
        backend.opener.open.return_value = io.BytesIO(b'{"data":{"executionStarted":true}}')
        result = backend.call("execute_tool", {"run_id":"run1", "tool":"whoami", "target":"localhost"})
        request = backend.opener.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
        self.assertTrue(request.full_url.endswith("/runs/run1/executions"))
        self.assertEqual(json.loads(request.data), {"tool":"whoami", "target":"localhost"})
        self.assertTrue(result["data"]["executionStarted"])
        with self.assertRaises(ValueError):
            backend.call("run_results", {"run_id":"../other"})
        self.assertEqual(backend.opener.open.call_count, 1)

    def test_backend_dispatch_and_validation(self):
        backend=Mock(); backend.call.return_value={"data":{"events":[{"stdout":"hex","exitCode":0}]}}
        server=Server(backend)
        request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_results","arguments":{"run_id":"test"}}}
        self.assertIn("error",server.handle(request))
        server.handle({"jsonrpc":"2.0","id":2,"method":"initialize"})
        server.handle({"jsonrpc":"2.0","method":"notifications/initialized"})
        self.assertFalse(server.handle(request)["result"]["isError"])
        backend.call.assert_called_once_with("run_results",{"run_id":"test"})
        request["params"]["arguments"]["approved"]=True
        self.assertIn("error",server.handle(request))
        self.assertEqual(backend.call.call_count,1)

    def test_malformed_arguments_do_not_dispatch_and_server_recovers(self):
        backend = Mock()
        backend.call.return_value = {"data": {"runs": []}}
        server = Server(backend)
        server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"})

        invalid_requests = (
            {"name": "list_runs", "arguments": {"unexpected": "value"}},
            {"name": "execute_tool", "arguments": {"run_id": "run1", "tool": "sh", "target": "localhost"}},
            {"name": "run_results", "arguments": {"run_id": ""}},
        )
        for index, params in enumerate(invalid_requests, start=2):
            with self.subTest(params=params):
                reply = server.handle(
                    {"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": params}
                )
                self.assertIn("error", reply)
        backend.call.assert_not_called()

        reply = server.handle(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "list_runs", "arguments": {}},
            }
        )
        self.assertFalse(reply["result"]["isError"])
        backend.call.assert_called_once_with("list_runs", {})

if __name__=="__main__": unittest.main()


class LabAdapterTests(unittest.TestCase):
    def test_lab_methods_cannot_register_or_approve_scope(self):
        from server import TOOLS
        names={t['name'] for t in TOOLS}
        self.assertTrue({'lab_status','lab_plan','lab_propose','lab_execute','lab_result','lab_cancel'}<=names)
        self.assertFalse(any(word in n for n in names for word in ['register','approve','verify','install','root']))

    def test_lab_paths_and_ports_are_validated_without_dispatch(self):
        backend=Backend();backend.token='isolated-test-token';backend.opener=Mock()
        backend.opener.open.return_value=io.BytesIO(b'{"data":{"status":"proposed"}}')
        backend.call('lab_propose',{'run_id':'owned-run','tool':'lab_nmap','ports':'80,443','scheme':'http'})
        request=backend.opener.open.call_args.args[0]
        self.assertTrue(request.full_url.endswith('/runs/owned-run/lab/operations'))
        self.assertEqual(json.loads(request.data),{'tool':'lab_nmap','ports':[80,443]})
        for bad in ['0','80;id','1-65535','80,99999']:
            with self.assertRaises(ValueError):backend.call('lab_propose',{'run_id':'owned-run','tool':'lab_nmap','ports':bad,'scheme':'http'})
        with self.assertRaises(ValueError):backend.call('lab_execute',{'run_id':'owned-run','operation_id':'../../elsewhere'})
        self.assertEqual(backend.opener.open.call_count,1)
