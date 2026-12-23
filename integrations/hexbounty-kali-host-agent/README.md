# Kali host inventory MCP

This stdio MCP server runs unprivileged and exposes only:

- `host_status`: local OS and process identity.
- `tools_discover`: paginated, read-only names and paths for executables in
  fixed system directories that are not writable by the agent or group/world.
- `tool_details`: package owner/version metadata from `dpkg-query`.

Every discovered entry is explicitly marked `inventory_only` and
`not_executable`. The server does not invoke discovered binaries, open network
connections, contact the HexBounty backend, access credentials, install
packages, or use a privileged broker. Discovery is not authorization.

Run `python3 agent.py` as the unprivileged host-agent user. The existing
per-user launcher can supervise this process; never run it as root.

Run tests with:

```sh
python3 -m unittest -v
```

The stdio inventory interface remains separate. Phase 5.8 adds `transport.py`,
an authenticated TLS JSON-RPC MCP endpoint consumed by the existing Go controller.
It reuses the inventory dispatcher and adds six fixed adapters: `kali_id`,
`kali_whoami`, `kali_uname`, and each command's `--version` variant.
Discovered arbitrary executables remain non-executable.

The deployed transport uses TLS over a Unix socket, not a new TCP listener.
The rootless candidate lab has no route to the host LLM. A read-only socket
mount permits the required communication without opening network egress.
A named ACL grants socket access only to the app's mapped UID (100099 for
container UID 100 in this installation). The app's separate client-token
volume contains only its mode-0600 bearer token and pinned public certificate.
The host private key never enters the container. The user systemd service is
unprivileged, uses NoNewPrivileges and filesystem protections, and refuses root.
See `hexbounty-kali-host-agent.service.example` for the installed configuration.
Do not copy its host-specific UID/path assumptions to another installation.

Execution accepts only `{ "target": "localhost" }`, runs absolute protected
system binaries without a shell, and supplies no client-controlled arguments.
Limits: two concurrent commands, 60 accepted commands/minute, five seconds per
command, 16 KiB per output stream, and a bounded replay cache. Context cancellation
sends authenticated MCP cancellation; process groups are killed on cancellation,
timeout or output overflow. Audit entries persist request ID, tool, status,
duration and output hash, never credentials. Root, shell, package installation,
and network-testing adapters are unavailable even if a model requests them.
The existing backend exact-command approval and autonomy policies still apply.

The same private transport offers a fixed local inference bridge for the
controller, with no caller-supplied URL or cloud fallback. It adapts the existing
completion contract to native Ollama JSON-schema output with `think:false`,
`num_ctx:2048`, bounded completion tokens and reported usage. This avoids requiring
native model tool calls. Go validates the actual model JSON, scope and allowlist
before dispatch; model text is never shell code. Inference remains bounded by the
controller's 1–120 second timeout and token/decision/execution budgets.

Candidate deployment uses both Compose files:

```sh
docker --context rootless compose -f deploy/hexbounty/compose.phase47.yml -f deploy/hexbounty/compose.phase58.yml up -d --no-build app docker-api-proxy
```

`Dockerfile.phase58` overlays a locally compiled backend and built frontend on
the previously working image, preserving its tools and configuration. Its build
context must contain only `hexbounty`, `fe/`, and the Dockerfile; exclude private
runtime files. The explicit phase58 Compose image prevents a legacy `.env` image
selection from silently deploying an old binary.

Acceptance scripts are candidate-specific. `accept_phase58.py` creates/reuses
one explicitly authorized local run, executes only these benign adapters, and
updates only its own evidence-backed report. `verify_phase58_baseline.py` checks
the private pre-change snapshot, original records, 30 exports and 30 non-admin
denials. Neither script prints credentials. Retained failed inference attempts
are audit data, not successful executions.


## Phase 5.9 operator-scoped lab adapters

`lab.py` adds a private durable SQLite assessment registry, enabled only by the
host service's `--lab-registry` path. It is empty on the deployed candidate: no
online target, lease, operation or plan has been registered. `local_fixture=True`
is a constructor-only testing option that permits only loopback; no deployed CLI
or environment variable enables it. The production registry rejects loopback,
CIDRs, hostnames, non-private addresses, and unsupported platforms.

The browser operator must register an exact assigned IPv4, up to eight permitted
ports, an expiry within four hours, an actual OpenVPN tun interface, and a
platform permission reference covering AI automation/evaluation. The run target
and exact allowlist must match. HTB/THM's current default policies restrict this
use; a normal free-machine assignment alone does not establish that permission.
No account automation, VPN login, machine spawning or installation is performed.

Four fixed host adapters are available only through the registry:

- Nmap: real `/usr/lib/nmap/nmap`, `--unprivileged -sT -sV --version-intensity 0`,
  explicit ports, no DNS/NSE/scripts, scan rate 2, retries 0, host timeout 20s.
  The distro `/usr/bin/nmap` wrapper adds `--privileged`; it is deliberately not
  used. `setpriv --no-new-privs` suppresses the binary's installed file capabilities.
- Curl: literal scoped IP/port, fixed HTTP root, HEAD or bounded GET, no proxy,
  no redirect following, certificate verification retained, 3s connect/8s total.
- OpenSSL: fixed `s_client` certificate inspection with IP verification and
  `-verify_return_error`; untrusted certificates remain failures.
- Nuclei: HTTP only, one pinned reviewed root-response observation template;
  no exploit assertion, arbitrary templates, OAST, updates, redirects or scripts.
  HTTPS is rejected because this adapter cannot promise certificate verification;
  use Curl/OpenSSL for TLS. Template SHA-256 is checked before approval/execution.

Every valid proposal is persisted before approval, fingerprint-bound, single-use,
and expires after at most five minutes or the lease expiry. Execution requires
an exact VPN route to the assigned IP; it is checked again during execution.
Limits: two concurrent commands; one start/second and twelve starts/minute
(durable across service restarts); sixteen operations and three inference calls
per run; 25s process timeout; 16 KiB per output stream. Nmap version probes are
also bounded by intensity/host timeout. Child environments exclude proxy/API
credentials, constrain Go workers/memory, and use private temporary config/cache.
The service itself has a 512 MiB memory limit and 200% CPU quota.

Cancellation is owner-scoped. Public operation IDs are not cancellation
capabilities: private random RPC nonces map only to authorized in-flight jobs.
Denied retries cannot remove another in-flight cancellation handle. A command
claimed before a crash becomes `needs_review`, never automatically redispatched.
Completed operation retries return the stored result. Scope replacement and
expiry invalidate outstanding approvals. Redacted progress, output, evidence
hashes and audit records are durable; full results remain readable to the owner.
The lab client response cap is 512 KiB, while legacy MCP retains its 64 KiB cap.

The Go lab controller turns schema-validated Heretic selections into pending
approval proposals using server-owned target/port parameters. A plan never grants
permission. Verification marks evidence-backed observations, not automatically
vulnerabilities. Reports use the existing ownership-checked report API and three
export formats. Scope/approval/verification/report creation remain browser-only;
public backend MCP cannot create its own authorization.

Deployment uses `compose.phase47.yml` plus `compose.phase59.yml`, and
`Dockerfile.phase59` overlays the compiled backend/frontend on the accepted
phase58 image. The existing token, TLS socket/trust, PostgreSQL and UI are reused.
See the Phase 5.9 acceptance report for current test evidence and online blockers.

## Phase 6.0 assessment extensions

`scope.py` validates four operator-declared assessment kinds. LOCAL_LAB is loopback-only; remote kinds reject loopback/metadata/special addresses and require an exact interface, active window, declaration, provider confirmation, ports, paths, permitted methods and budget. Optional domains are repeatedly resolved to exactly the pinned IPv4. No ownership scan or cloud permission service is used. Exact scope revocation cancels pending/running operations and preserves results for review/export.

`adapters.py` is the reviewed extension point for typed Dig, no-referral WHOIS, ProjectDiscovery HTTPx and consent-gated passive Subfinder adapters. Discovery is not execution permission. Protected binaries, argv construction and explicit per-operation approval remain mandatory. HTTPx rejects the unrelated Python CLI and is HTTP-only, fixed-IP, no scheme fallback. Subfinder uses only `crtsh`, never active discovery, and requires a separately confirmed passive-source declaration. Neither adapter is claimed as remotely accepted. References: [HTTPx flags](https://docs.projectdiscovery.io/opensource/httpx/usage), [Subfinder flags](https://docs.projectdiscovery.io/opensource/subfinder/usage).

Workflow proposals contain at most four dependency-ordered tasks and never contain model-supplied shell/targets/flags. The backend queues proposals through TLS MCP and persists a PostgreSQL ledger; the host's atomic SQLite claim remains execution authority. Planning runs asynchronously with a 120-second ceiling, three inference reservations per run, bounded context/output, cancellation and restart interruption. Replanning consumes another reservation. Every command still needs exact approval. No automatic retry redispatches an uncertain command.

Complete evidence includes redacted output, exit/duration, timestamps, package version when discoverable, argv/arguments, scope/identity/approval references, observations and a canonical checksum. Reviews require intact evidence; false-positive disposition excludes an observation from reporting until explicit re-review. Severity/confidence are manual classifications and do not assert exploitability. Reports deduplicate observations and link actual evidence. PostgreSQL stores full redacted execution results; dashboard reconciliation reads uncertain host state without dispatching commands.

### Initial authorization and operating modes

Modern owned/authorized scopes can carry `initialAuthorization: true` and `executionMode: MANUAL | ASSISTED | AUTONOMOUS`. An omitted expiry receives a one-hour lease, never an indefinite grant; explicit restrictions are not overridden. Legacy platform leases retain their original approval requirements. Manual `/launch` validates and launches an operator-selected typed operation. Assisted mode binds a durable plan fingerprint and waits for one initial operator approval. Autonomous mode dispatches bound plan steps under the initial exact scope. The model cannot register scope, approve its own plan, select an executable or expand methods/targets.

The application driver runs at most two independent steps and respects dependency edges, host-global start pacing, the existing operation/plan budgets and a 15-minute worker deadline. Pause drains active work and stops new dispatch. Resume is explicit; uncertain or failed work requires review. Host restart pauses delegated state and preserves unknown execution outcomes without replay. Application restart requires an explicit resume after reconciliation. Cancelling an assessment also stops manually launched active operations. Results are persisted before draft report generation; unreviewed observations are labelled, not asserted as vulnerabilities. Autonomous completion can request bounded evidence-based follow-up for unattempted, available, already-permitted capabilities. Attempted tools are excluded and the host retains a maximum of three plans and sixteen operations per assessment. Assisted follow-up requires another exact plan approval. Failed or cancelled delegation cannot be reactivated by late model completion; fresh operator authorization is required.

For the existing native Ollama broker, an operator may set `HEXB_ASSESSMENT_MODEL` consistently on both application and host-agent startup; the existing Heretic model remains the default and the broker destination remains fixed. The alternative application-side local OpenAI-compatible transport uses `HEXB_OLLAMA_VIA_KALI_MCP=false`, `HEXB_OLLAMA_SERVER_URL` (HTTP(S) origin, without embedded credentials/path/query) and the same model setting. This does not install models or configure paid/cloud fallbacks. The bounded `/model-test` performs inference only and never dispatches a command. Compatibility with an additional local model must be tested, not inferred from configuration.

The shared runner waits for process exit after stdout/stderr EOF within the original timeout; EOF alone no longer triggers SIGKILL. Policy kills report their reason and signal; unexplained external signals remain unattributed. See Phase 7.0 evidence for the controlled before/after reproduction. No claim is made that this separate SIGKILL defect explains historical exit-143 events.
