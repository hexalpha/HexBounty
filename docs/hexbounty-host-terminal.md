# HexBounty host terminal

HexBounty supports two flow-terminal backends:

- `HEXB_TERMINAL_BACKEND=docker` (default): the existing Docker worker path.
- `HEXB_TERMINAL_BACKEND=host-ssh`: one persistent, host-key-verified SSH PTY per flow, logged in as the configured host account.

Host mode is intentionally opt-in. It does not create a terminal Docker container or volume. The application keeps a logical `host-ssh` terminal record so existing term-log foreign keys, GraphQL flow associations, subscriptions, and the Terminal tab continue to work. The record is not a Docker object. Docker remains available for rollback and for unrelated application components.

## Host command policy

`HEXB_HOST_TERMINAL_COMMAND_POLICY` is server-only configuration, not a prompt
or API option. Set it in the ignored `deploy/hexbounty/.env`; the launcher loads
the host-SSH overlay automatically on start/recreation. Defaults and examples
remain `exact`. Unknown values fail startup rather than silently changing modes.

- `exact`: host commands must match the flow's persisted operator command list.
- `scoped`: preserves the previous flow policy: terminal-only flows require the
  exact list; other flows retain their existing tool/origin restrictions. This
  is not a new shell/URL/IP sandbox and must not be described as one.
- `unrestricted`: explicit host-SSH-only opt-in. The executor verifies a nonzero
  operator and flow ID against the application flow-owner query before enabling
  dynamically generated commands and pipelines. Persisted/client JSON cannot
  supply this runtime authority. Docker rollback does not inherit the override.

Terminal-only search, browser and delegated research restrictions are enforced
independently in all modes. The shared context guard remains mandatory. The
unrestricted execution subtask carries the original persisted task input, rather
than a generic instruction to "complete the operator request". It verifies that
the task belongs to the current flow and refuses missing/empty instructions;
otherwise an execution agent could receive no actual requested checks.
The authorized flow detail API exposes `terminal_command_policy` for the visible
**Unrestricted Kali Host Terminal** warning; denied lookups do not expose it.

The existing toolcall record stores redacted `host_terminal_audit` argument
metadata: flow ID, operator ID, mode, command and start timestamp. Completion
adds exit status and execution state in a `[host terminal audit]` result trailer
and a structured application-log event. Handler failures/unknown exits are not
reported as successful exit zero. These annotations are not sent back to the
model or appended to the raw xterm stream. Existing application secret-pattern
redaction applies to audit arguments/results; it cannot detect every possible
secret in arbitrary shell output. PTY stdout/stderr are merged by normal PTY
semantics. Do not put credentials in terminal commands.

Unrestricted mode intentionally gives generated commands the existing host
account's permissions, including filesystem/network access. It is suitable
only for the explicitly authorized disposable local VM, not shared or exposed
deployments. It is not a substitute for target authorization or an OS sandbox.
To revoke it, change the ignored environment value to `exact` and recreate only
`app` through the normal launcher (`HexBounty --rebuild --no-browser`); a plain
Docker restart preserves an existing container's environment, not new values.
Keep `HEXB_LLM_CONTEXT_WINDOW=16384` in this local environment: the base Compose
passes an explicit value through in Docker rollback mode too. An unset value
remains empty for deployments that have not configured this local-model guard.

## Configuration

The app container receives these settings through the deployment environment:

```text
HEXB_TERMINAL_BACKEND=host-ssh
HEXB_HOST_SSH_HOST=host.docker.internal
HEXB_HOST_SSH_PORT=22
HEXB_HOST_SSH_USER=kali_hex
HEXB_HOST_SSH_KEY_PATH=/opt/hexbounty/ssh/id_ed25519
HEXB_HOST_SSH_KNOWN_HOSTS_PATH=/opt/hexbounty/ssh/known_hosts
HEXB_HOST_SSH_SHELL=/usr/bin/zsh
HEXB_HOST_SSH_START_DIR=/home/assessment-user
```

Use the local override only after the key and `known_hosts` files have been
created and the SSH path has been checked:

```text
docker compose -p hexbounty -f deploy/hexbounty/compose.yml -f deploy/hexbounty/compose.host-ssh.yml up -d --no-deps app
```

For reboot-safe launcher use, set `HEXB_TERMINAL_BACKEND=host-ssh` in the
deployment `.env`. The HexBounty launcher reads that setting and automatically
adds `compose.host-ssh.yml`; Docker mode or an unset value uses only the base
Compose file.

The base Compose file remains the Docker-mode rollback path and does not mount
host SSH credentials.

The private key and dedicated `known_hosts` file are mounted read-only into `hexbounty-app` from paths outside Git. The public key is restricted to the HexBounty bridge subnet with `from=`, agent forwarding, port forwarding, and X11 forwarding disabled. The host SSH server's existing configuration is preserved; any daemon configuration change must be made as a validated drop-in and checked with `sshd -t` before reload.

The host account's login shell is detected from `/etc/passwd` and passed as `HEXB_HOST_SSH_SHELL`; it must not be replaced with `bash` when the account uses `zsh`. The session starts at `/home/assessment-user`, keeps one PTY for the flow, serializes commands, streams terminal chunks into the existing term-log subscription, preserves shell state between commands, and sends Ctrl+C only to the current PTY command on cancellation.

The Terminal tab labels a logical host session as **Kali Host Terminal** and shows
the session name and recorded connection state. It renders that flow's actual
PTY output with ANSI colours and Unicode, without inferring the current working
directory. The managed shell suppresses its interactive prompt; submitted
commands and completion events are explicitly labelled by the backend. It is an
output viewer for HexBounty's shell, not a mirror of unrelated desktop terminals.

Font zoom, an expanded view (Escape to restore), and a follow-output toggle make
long output readable. Searching highlights the intact host buffer; filtering out
individual PTY chunks would break split ANSI sequences. Multiple host sessions
are selectable separately so their control sequences cannot interleave. Large
history replays and incoming live chunks share an ordered write queue.

The expandable event ledger shows timestamps, command/output types and task IDs.
It initially shows 24 recent events and can reveal older ones. Control characters
are escaped in the ledger; xterm above renders the original stream. Completion
events include the actual exit code, and execution failures are logged to the
terminal. Ordinary PTY stdout/stderr may be merged by the remote shell.

Docker mode remains the rollback command:

```text
HEXB_TERMINAL_BACKEND=docker docker compose -p hexbounty -f deploy/hexbounty/compose.yml up -d --no-deps app
```

Do not expose the SSH port through Compose or place a private key, password, cookie, token, model secret, or runtime state in the repository.

## Local target addresses and command policy

Docker worker terminals can resolve `http://hexbounty-juice-shop:3000` on the
private bridge. The original Kali host uses the published loopback address
`http://127.0.0.1:3000` instead. Keep Juice Shop published on `127.0.0.1:3000:3000`.
Host mode rejects the known Docker-only hostname with an address hint; it never
rewrites arbitrary targets.

Flow `functions` JSON can carry `policy` with `terminal_only`,
`external_search_disabled`, `external_browser_disabled`,
`allowed_http_origins`, and `allowed_commands`. The explicit UI instructions
“Use only the original Kali host terminal” and “External search ... disabled”
activate these opt-outs. A `Run exactly:` block ending at `Then stop` becomes
the command allowlist. Constrained calls without an exact command list fail
closed. This policy is stored in the existing JSON record and inherited by
assistant executors; it requires no schema change.

Constrained flows expose terminal execution and closing-result tools, never
search/browser/delegation tools. Backend dispatch checks every request again
before executing a handler, records `policy_blocked`, and does not retry a
blocked call. Local execution has one deterministic execution subtask (maximum
three) and a bounded agent loop. Normal unrestricted flows retain search.
The command list is an execution restriction, not an OS sandbox: the SSH
account still has its existing host permissions. Only approved commands
should be placed in a constrained flow.

## Explicit diagnostic requests

New-flow inputs with an explicit prefix (`run command`, `run comand`,
`execute command`, `execute` followed by a quoted command, or `terminal:`) are
handled separately from ordinary natural-language requests. The diagnostic
path accepts only one line, up to 128 characters, and the read-only commands
`whoami` or `pwd` (the `execute` prefix accepts an unquoted allowlisted command
as well). Unsupported commands are rejected before flow creation.
Accepted requests require `HEXB_TERMINAL_BACKEND=host-ssh`, disable search and
browser tools, skip title and subtask planning, and permit one exact terminal
call regardless of the configured command-policy mode. They do not enable a
general-purpose manual shell API. Ordinary requests without an explicit
command prefix continue through the existing planner.

## PTY rendering and model context

The login shell retains its normal configuration, aliases and functions. Its
line editor is disabled for complete machine-submitted commands to avoid
duplicate input and marker echo. Completion frames are consumed by a streaming
decoder, not sent to clients. UTF-8 boundaries survive storage; ordinary short
output is emitted immediately. Host terminal chunks go directly to xterm's
stateful parser without per-chunk ANSI stripping or injected newlines. Refresh
replays the ordered byte stream once. PTY stderr can be merged by the OS.

The host-SSH overlay sets `HEXB_LLM_CONTEXT_WINDOW=16384` and smaller existing
summarizer byte limits. The custom provider's shared HTTP boundary applies the
Windows server's `/apply-template` and `/tokenize` endpoints to every completion,
including all agent roles, summaries and reports. Input is capped at 14,500
tokens or less after output reservation and a 512-token margin. Verbose tool
outputs and older assistant text are compacted with explicit markers; system
instructions, user scope, tool-call IDs and paired results remain intact.
If exact tokenization fails, the supported Qwen3 text profile uses a conservative
local bound: the ASCII-escaped, indented complete wire JSON byte count, plus
2,048 bytes of fixed chat/tool framing, 256 per message/tool/tool call, and
32 for special/generation tokens. This is one token per possible rendered byte,
not bytes divided by four. System prompts, messages, schemas, results and call
arguments are included. History is compacted before refusing an over-budget
request. Unknown models, custom per-request templates and non-text content
cannot use the fallback. It is not a bound for arbitrary server-side templates.

The bound is compiled into the final binary (`provider/context_fallback.go`),
so no temporary file, vocabulary download, working directory or runtime mount
is required. Provider registration probes the root `/apply-template` and
`/tokenize` endpoints with a short timeout. Startup logs report
`local context budget initialized` and `llama_cpp` or `conservative_fallback`;
each approved request logs its mode and bounded input/output counts. A
10-second failure cooldown avoids repeated blocking tokenizer probes, then
exact counting is attempted again. Errors name sanitized HTTP/transport/JSON
categories, never prompts, keys or response bodies. The production build runs
the guard's offline regression tests before packaging the application.

If protected instructions/schemas still cannot fit, generation is refused
without sending an oversized completion. Fallback does not restore an offline
inference server: a generation connection failure remains an upstream error.
The Windows runtime and its model configuration are not changed.
