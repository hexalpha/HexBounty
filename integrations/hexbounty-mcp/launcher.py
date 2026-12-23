#!/usr/bin/env python3
"""Foreground stdio lifecycle and bounded local health checks; never prints tokens."""
import json
import os
from pathlib import Path
import sys
import urllib.request
from server import Backend, Server, main

def configure():
    directory = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home()/".config")))/"hexbounty"/"mcp"
    candidate_certificate = Path.home()/".local/share/hexbounty/phase47/app.crt"
    os.environ.setdefault("HEXB_MCP_BACKEND_URL", "https://127.0.0.1:8547")
    os.environ.setdefault("HEXB_MCP_TOKEN_FILE", str(directory/"token"))
    os.environ.setdefault(
        "HEXB_MCP_CA_FILE",
        str(candidate_certificate if candidate_certificate.is_file() else directory/"ca.crt"),
    )

def run():
    configure()
    action = sys.argv[1] if len(sys.argv)>1 else "status"
    if action == "start":
        main()  # stdio servers are owned by the client; EOF stops the process
        return
    if action == "ai-test":
        body={"model":"hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M", "think":False,"stream":False,"format":"json", "options":{"num_ctx":2048,"num_predict":96,"temperature":0}, "messages":[{"role":"system","content":"Return only {\"tool\":\"whoami\"}. No reasoning."},{"role":"user","content":"Select whoami for local identity."}]}
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request("http://172.18.0.1:11434/api/chat", data=json.dumps(body).encode(),headers={"Content-Type":"application/json"}),timeout=45) as response:
            result=json.load(response)
        if not result.get("done") or result.get("done_reason")!="stop" or json.loads(result["message"]["content"])!={"tool":"whoami"}:
            raise ValueError("model did not return the required compact proposal")
        print('{"model":"Heretic","proposal":{"tool":"whoami"},"requests":1}')
        return
    backend=Backend()
    if not backend.token:
        raise ValueError("configure a supported user API token first")
    request=urllib.request.Request(backend.url+"/api/v1/hex/workspace/mcp/tools",headers={"Authorization":"Bearer "+backend.token})
    with backend.opener.open(request,timeout=10) as response:
        inventory=json.load(response)
    server=Server(backend)
    server.handle({"jsonrpc":"2.0","id":1,"method":"initialize"})
    server.handle({"jsonrpc":"2.0","method":"notifications/initialized"})
    tools=server.handle({"jsonrpc":"2.0","id":2,"method":"tools/list"})["result"]["tools"]
    if action == "tools":
        print(json.dumps({"mcpTools":[tool["name"] for tool in tools],"backend":inventory},separators=(",",":")))
    elif action == "status":
        print('MCP: stdio ready; TLS verified; authenticated backend reachable. Each client owns its foreground process. End-to-end execution must be verified separately.')
    else:
        raise ValueError("expected start, status, tools or ai-test")

if __name__=="__main__":
    try: run()
    except Exception as exc:
        print("HexBounty MCP: " + str(exc),file=sys.stderr)
        sys.exit(1)
