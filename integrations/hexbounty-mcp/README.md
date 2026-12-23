# HexBounty lightweight MCP

Dependency-free Python stdio adapter using MCP 2025-06-18 initialize/initialized,
tools/list and tools/call. Execution and persistence remain in the existing Go
backend. No cloud provider, native model function calls, shell interpreter,
new database, migration, or volume is introduced.

Launch with `python3 integrations/hexbounty-mcp/server.py` from the repository.
Set these environment variables in the MCP client's private configuration:

- `HEXB_MCP_TOKEN`: existing HexBounty user API token (never commit it).
- `HEXB_MCP_CA_FILE`: trusted local certificate/CA PEM for the backend. The
  rootless launcher pins `~/.local/share/hexbounty/phase47/app.crt` when present.
- `HEXB_MCP_BACKEND_URL`: defaults to `https://127.0.0.1:8547`; local HTTPS only.

TLS verification and hostname validation are required. The Phase 4.7 disposable
lab CA lacks a Key Usage extension accepted by Python's strict verifier, so the
launcher uses the exact candidate serving certificate as a trust pin instead of
weakening TLS or overwriting another CA file. Refresh that pin after certificate
rotation. Tokens are forwarded only to the configured local backend; redirects
and proxy environment variables are disabled in the adapter.

Create an authorized, scoped run in the dashboard, or use `list_runs` with an
authenticated API token to discover owned runs, then call `propose_tool` with
`run_id` and a short `intent`. The backend sends only a static cached-in-code
system prompt and that intent to local Ollama, once. It uses the installed
Heretic model at `http://172.18.0.1:11434` with JSON mode, `think:false`,
`num_ctx:2048`, `num_predict:96`, and `temperature:0`. It accepts one tool name
only, binds the target from the stored run, and validates locally. Truncation,
reasoning text, extra properties, unknown tools and multiple JSON values fail;
there are no planning retries or log-feedback calls. Ollama's own KV caching
is managed by Ollama; this adapter does not claim control over that cache.

The dashboard's **Propose one tool** button uses the same endpoint. Review the
proposal and record exact command approval there. MCP intentionally exposes no
approval method. `execute_tool` accepts `run_id`, `tool`, `target`; execution
requires a matching stored approval and run authorization. `run_results` reads
persisted stdout, stderr and execution metadata; it does not feed them to Ollama.
The dashboard replays the same events through its existing authenticated SSE.
The browser workspace run-list remains session-cookie authenticated; MCP uses the
separate token-authenticated `list_runs` operation instead of attempting to reuse
or synthesize a browser cookie.

Tools: nmap (bounded top ports), curl (HTTPS HEAD, no redirects), dig, nslookup, whoami, uname, Nuclei v3.9.0, ProjectDiscovery HTTPx v1.9.0, WhatWeb v0.6.4 and Subfinder v2.9.0. Nuclei uses one bundled health template with updates disabled; the other new adapters emit bounded structured output. Identity tools require localhost/loopback in the run scope.
The existing registry remains the command source. Its inventory reports the tool group, binary, execution location, read-only status and approval requirement; unavailable binaries remain unavailable. Targets are hostnames or IPs, not URLs or command options. Scope uses exact host/IP and existing wildcard matches, plus exclusions; it is not a DNS rebinding defense. No AI authorization or policy validator is used. All commands still require operator approval.

Executables run **where the backend runs**, with its account permissions. Kali
host executables are not automatically available inside the app container. No SSH shell fallback is used. The app image includes pinned official releases for Nuclei, ProjectDiscovery HTTPx and Subfinder, plus the official WhatWeb release and its pinned Ruby dependencies. Existing BusyBox supplies whoami and uname.

Tests:

```sh
(cd integrations/hexbounty-mcp && python3 -m unittest -v)
(cd backend && go test ./pkg/tools ./pkg/server/services ./pkg/server)
(cd backend && HEXB_TEST_LOCAL_OLLAMA=1 go test ./pkg/tools -run TestAssessmentLiveOllama -v)
(cd frontend && node node_modules/vitest/vitest.mjs run src/pages/hexbounty/run-detail.test.tsx)
```

New endpoints require an approved backend/frontend deployment before live MCP
calls can use them. Existing workspace schema and authentication must already be
available; tests use isolated fixtures and do not migrate the running database.

The authenticated workspace also exposes durable read-only workflows at
`POST /api/v1/hex/workspace/runs/:runID/workflows`,
`GET /api/v1/hex/workspace/runs/:runID/workflows`, and
`POST /api/v1/hex/workspace/runs/:runID/workflows/:taskID/cancel`. Each task is
typed before execution, persisted with stdout, stderr, exit code, duration and
attempt count. Queued work resumes after an app restart; a task left in
`running` becomes `needs_review` and is not replayed because the backend cannot
prove whether the external command completed. Tasks may depend on earlier
tasks and are bounded to two attempts and two minutes per execution.

The autonomous agent controller currently uses the backend's local typed
executor rather than this stdio MCP transport. The adapter's `execute_tool`
calls back to the same backend's REST execution API and requires exact operator
approval; it is not an autonomous execution worker.

Protocol reference: [MCP 2025-06-18 tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools).

## Global launcher

`hexbounty mcp start` runs stdio in the foreground, owned by its MCP client;
closing stdin stops it. `hexbounty mcp status` checks verified TLS and supported
API-token authentication against the backend. `hexbounty mcp tools` lists the
three MCP methods and live backend inventory. `hexbounty ai test` makes one
bounded JSON request to the local Heretic model (no execution).

Private configuration defaults to `~/.config/hexbounty/mcp/ca.crt` and `token`.
The token file must be mode 0600. Create it using the authenticated dashboard's
supported token endpoint; do not construct JWTs manually. The adapter uses
`/api/v1/hex/workspace/mcp/` routes with standard token authentication. Run
creation and approvals remain browser-session-only routes.

## Separate Kali host inventory MCP

The independent unprivileged host inventory server is maintained in
[`../hexbounty-kali-host-agent/`](../hexbounty-kali-host-agent/). It provides
read-only OS status, executable inventory, and Debian package metadata. It
does not execute discovered tools, call the backend, or connect to the
autonomous controller. Do not treat tool discovery as permission to execute a
binary. The current Phase 5.0 controller-to-host MCP transport remains
unimplemented.


## Phase 5.8 local host execution

The Go controller now supports the authenticated host transport described in
[`../hexbounty-kali-host-agent/README.md`](../hexbounty-kali-host-agent/README.md).
Only the six explicitly named `kali_*` identity/version adapters execute there;
existing assessment tools retain their application-container location. The
controller's host-only configuration is `HEXB_KALI_MCP_URL`,
`HEXB_KALI_MCP_SOCKET`, `HEXB_KALI_MCP_CA_FILE`, `HEXB_KALI_MCP_TOKEN_FILE`, and
`HEXB_OLLAMA_VIA_KALI_MCP=true`. Missing credentials/trust fail closed. Inventory
configuration is labeled configured, not proof of successful execution. The
candidate's live acceptance report records actual executions separately.


## Phase 5.9 lab control

Ten stdio methods are now advertised: the four existing methods plus
`lab_status`, `lab_plan`, `lab_propose`, `lab_execute`, `lab_result`, `lab_cancel`.
Lab methods carry an owned run ID; operation paths and bounded port strings are
validated. They use the same verified local backend TLS/user API-token contract.
There is no scope registration, approval, evidence verification or report-creation
method in this automation adapter. Those actions require the operator's browser
session. An AI selection can only produce a pending exact command proposal.

No online scope is configured. HTB/THM platform rules, an assigned target and VPN
routing must be satisfied before an operator can authorize network testing.
The retained phase59 evidence is explicitly owned-loopback testing, not online
acceptance. The current operator API token was renewed normally after its prior
JWT expired, preserving user/role and archiving the expired file privately.
