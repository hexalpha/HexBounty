#!/usr/bin/env python3
"""Dependency-free MCP stdio bridge to the authenticated HexBounty backend.
No approval tool is exposed: approve the exact command in the dashboard.
"""
import json
import os
import re
import ssl
import sys
from pathlib import Path
import urllib.error
import urllib.request

VERSION = "2025-06-18"
TOOLS = [
    {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}}
    for name, description, properties in [
        ("list_runs", "List authenticated assessment runs available to MCP.",
         {}),
        ("propose_tool", "Propose one local tool for an existing scoped run; does not execute or approve.",
         {"run_id": {"type": "string"}, "intent": {"type": "string", "maxLength": 500}}),
        ("execute_tool", "Execute a typed proposal only after exact operator approval in the dashboard. Results are asynchronous; use run_results.",
         {"run_id": {"type": "string"}, "tool": {"type": "string", "enum": ["nmap", "curl", "dig", "nslookup", "whoami", "uname", "kali_id", "kali_whoami", "kali_uname", "kali_id_version", "kali_whoami_version", "kali_uname_version"]}, "target": {"type": "string"}}),
        ("run_results", "Read persisted actual command results and audit events for an owned run.", {"run_id": {"type": "string"}}),
    ]
]

# Lab policy registration, approval, verification and report publication stay
# browser-session-only. This adapter cannot authorize its own network traffic.
TOOLS += [{"name":name,"description":description,"inputSchema":{"type":"object","properties":properties,"required":list(properties),"additionalProperties":False}} for name,description,properties in [
 ("lab_status","Read owned lab scope, VPN route, plans and execution evidence.",{"run_id":{"type":"string"}}),
 ("lab_plan","Ask local Heretic for a bounded plan; grants no authorization.",{"run_id":{"type":"string"},"objective":{"type":"string","maxLength":500}}),
 ("lab_propose","Propose an exact lab command; operator approval required in dashboard.",{"run_id":{"type":"string"},"tool":{"type":"string","enum":["lab_nmap","lab_curl","lab_openssl","lab_nuclei"]},"ports":{"type":"string"},"scheme":{"type":"string","enum":["http","https"]}}),
 ("lab_execute","Execute one already-approved lab operation. Replays do not redispatch.",{"run_id":{"type":"string"},"operation_id":{"type":"string"}}),
 ("lab_result","Read full owned operation evidence.",{"run_id":{"type":"string"},"operation_id":{"type":"string"}}),
 ("lab_cancel","Cancel an owned lab operation.",{"run_id":{"type":"string"},"operation_id":{"type":"string"}}),
]]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class Backend:
    def __init__(self):
        self.url = os.environ.get("HEXB_MCP_BACKEND_URL", "https://127.0.0.1:8547").rstrip("/")
        from urllib.parse import urlsplit
        parsed = urlsplit(self.url)
        if parsed.scheme != "https" or parsed.hostname not in ("127.0.0.1", "localhost", "::1") or parsed.username or parsed.path or parsed.query or parsed.fragment:
            raise ValueError("backend must be a local HTTPS origin")
        self.token = os.environ.get("HEXB_MCP_TOKEN", "")
        token_file = os.environ.get("HEXB_MCP_TOKEN_FILE")
        if not self.token and token_file:
            path = Path(token_file)
            if path.stat().st_mode & 0o077:
                raise ValueError("token file must have mode 0600")
            self.token = path.read_text().strip()
        ca_file = os.environ.get("HEXB_MCP_CA_FILE")
        if not ca_file:
            candidate_certificate = Path.home() / ".local/share/hexbounty/phase47/app.crt"
            if candidate_certificate.is_file():
                ca_file = str(candidate_certificate)
        context = ssl.create_default_context(cafile=ca_file)
        self.opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))

    def call(self, name, args):
        if not self.token:
            raise ValueError("HEXB_MCP_TOKEN is required; use a HexBounty user API token")
        if name == "list_runs":
            suffix, body = ("runs", None)
            run_id = None
        elif name.startswith('lab_'):
            run_id=args['run_id']
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',run_id):raise ValueError('invalid run_id')
            operation=args.get('operation_id','')
            if operation and not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',operation):raise ValueError('invalid operation id')
            suffix,body={'lab_status':('lab',None),'lab_result':('lab/operations/'+operation,None),'lab_plan':('lab/plan',{'objective':args.get('objective')}),'lab_execute':('lab/operations/'+operation+'/execute',{}),'lab_cancel':('lab/operations/'+operation+'/cancel',{})}.get(name,('',None))
            if name=='lab_propose':
                raw=args.get('ports','')
                if not re.fullmatch(r'[0-9]{1,5}(,[0-9]{1,5}){0,7}',raw):raise ValueError('one to eight explicit ports required')
                ports=[int(p) for p in raw.split(',')]
                if any(not 1<=p<=65535 for p in ports):raise ValueError('invalid port')
                proposal={'tool':args['tool']}
                if args['tool']=='lab_nmap':proposal['ports']=ports
                else:
                    if len(ports)!=1:raise ValueError('adapter requires one port')
                    proposal['port']=ports[0]
                    if args['tool']!='lab_openssl':proposal['scheme']=args['scheme']
                suffix,body='lab/operations',proposal
            path='/api/v1/hex/workspace/mcp/runs/'+run_id+'/'+suffix
            return self._request(path,body,timeout=130 if name=='lab_plan' else 40)
        else:
            run_id = args["run_id"]
            suffix, body = {
                "propose_tool": ("proposals", {"intent": args.get("intent")}),
                "execute_tool": ("executions", {"tool": args.get("tool"), "target": args.get("target")}),
                "run_results": ("events", None),
            }[name]
        if run_id is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", run_id):
            raise ValueError("invalid run_id")
        path = "/api/v1/hex/workspace/mcp/" + suffix
        if run_id is not None:
            path = "/api/v1/hex/workspace/mcp/runs/" + run_id + "/" + suffix
        return self._request(path,body)

    def _request(self,path,body,timeout=50):
        req = urllib.request.Request(self.url + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise ValueError(f"backend HTTP {exc.code}") from None

class Server:
    def __init__(self, backend):
        self.backend, self.initialized, self.ready = backend, False, False

    def handle(self, request):
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
        method, params = request["method"], request.get("params", {})
        if "id" not in request:
            if method == "notifications/initialized" and self.initialized:
                self.ready = True
            return None
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        def error(code, message):
            return dict(reply, error={"code": code, "message": message})
        if not isinstance(params, dict):
            return error(-32602, "Invalid params")
        if method == "initialize":
            if self.initialized:
                return error(-32600, "Already initialized")
            self.initialized = True
            return dict(reply, result={"protocolVersion": VERSION, "serverInfo": {"name": "hexbounty", "version": "0.1.0"}, "capabilities": {"tools": {}}})
        if method == "ping":
            return dict(reply, result={})
        if not self.ready:
            return error(-32600, "Initialize first")
        if method == "tools/list":
            return dict(reply, result={"tools": TOOLS})
        if method != "tools/call":
            return error(-32601, "Method not found")
        spec = next((tool for tool in TOOLS if tool["name"] == params.get("name")), None)
        args = params.get("arguments", {})
        if spec is None:
            return error(-32602, "Unknown tool")
        properties = spec["inputSchema"]["properties"]
        if not isinstance(args, dict) or set(args) != set(properties) or any(not isinstance(v, str) or not v or len(v) > 500 for v in args.values()):
            return error(-32602, "Invalid arguments")
        if "tool" in args and args["tool"] not in properties["tool"]["enum"]:
            return error(-32602, "Unsupported tool")
        try:
            result = self.backend.call(spec["name"], args)
            return dict(reply, result={"content": [{"type": "text", "text": json.dumps(result, separators=(",", ":"))}], "isError": False})
        except (ValueError, OSError) as exc:
            return dict(reply, result={"content": [{"type": "text", "text": str(exc)}], "isError": True})

def main():
    server = Server(Backend())
    while True:
        line = sys.stdin.buffer.readline(65537)
        if not line:
            return
        if len(line) > 65536:
            return  # bounded transport; close oversized sessions
        try:
            reply = server.handle(json.loads(line))
        except (ValueError, TypeError):
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if reply is not None:
            print(json.dumps(reply, separators=(",", ":")), flush=True)

if __name__ == "__main__":
    main()
