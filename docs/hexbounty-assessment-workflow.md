# Terminal and assessment planning

Host SSH flows use the existing persistent PTY and live terminal subscriptions.
The Terminal tab adds a Kali-inspired dark palette and session frame, connection
state, chunk count and task/subtask activity from backend records. Task status is
not inferred from terminal text. Failed steps are not counted as finished.
The terminal remains an output viewer; use the existing flow controls to stop work.
Shell prompts, commands and output are supplied by the real host session.
The UI no longer labels every target as the local Juice Shop or claims a fixed
current directory while the shell can change directories.

On New flow, **Prepare a step-by-step assessment plan** collects an authorized
target URL, allowed assets/program rules and exclusions. Submission prepends a
planning brief to the operator's original message, preserving provider selection,
attachments and existing form behavior. It requests visible tasks, approval before
execution/installation, evidence-based reporting and explicit unresolved blockers.
It does not start a run merely by selecting the option.

The dedicated HexBounty intake also requires an explicit authorization confirmation.
The API persists that confirmation with the run, normalizes URL/domain scope rules,
rejects targets covered by exclusions, and keeps the run in read-only mode. This
protects the intake boundary only; it is not a substitute for a worker sandbox,
per-command approval, or a live vulnerability result.

Assessment flows now persist an `assessment_planning` tool policy on the server.
While planning is active, terminal, browser, search, network, file, code,
pentester and delegated-agent tools are rejected; only planning/reporting tools
and the human-input barrier remain available. The worker creates the standard
visible assessment phases without making target requests or installing tools.

Execution requires an explicit follow-up in the form `approve command: <exact
command>`. That approval transitions the same flow and persistent Kali PTY to
one exact command, with search/browser tools still disabled. Each later command
requires another approval, so the authorization checkbox never authorizes a
whole assessment. The policy is still not a DNS/redirect scope validator or a
guarantee of a vulnerability; commands must remain within the displayed scope
and operator rules.

Tools, model catalog and artifacts lifecycle remain unchanged. Tool inventory
does not populate itself or install tools. No package was installed for this UI
change. A controlled installer needs an explicit package/source/version registry,
server-side operator approval, resource limits and auditable job state before it
can be described as an automatic product feature. No broad suite installation or
third-party target test is part of this change. Tool selection should follow the
program rules and actual need; GUI/licensed tools require their supported setup.

Reports must distinguish confirmed findings, unverified candidates, failed checks
and coverage limitations. No vulnerability is guaranteed. Official documentation
research remains subject to existing tool policy; terminal-only flows still have
their external Search/browser tools disabled.

The automated local web assessment chains HTTPx, WhatWeb and the bundled Nuclei
informational template through durable workflow tasks. Each task requires its
exact operator approval, stores raw output and parsed evidence, and downstream
tasks wait for structured evidence from their predecessor. The resulting
observations are persisted as evidence-linked informational findings and a draft
report with JSON, Markdown and HTML export. An informational template match is
not a confirmed vulnerability.

The authenticated command-preview endpoint builds the displayed argv using the same typed builder as execution. Its fingerprint binds the normalized target, arguments, tool policy and execution location. Approval stores that fingerprint; preview refreshes report the persisted approval state, while changed commands require a new operator decision.

Workflow clients may assign a unique `ref` to each task and name one or more prerequisites in `depends_on`. The service validates references and cycles, creates the entire graph in one transaction, returns `taskIdsByReference`, and starts tasks only after commit. Stored dependencies remain task IDs, including for older persisted workflows.

Autonomous read-only assessments accept an optional `allowedTools` list. The
controller persists it and presents only that list to the model; the backend
also rejects any model proposal outside the list and still applies the run's
scope and approval policy. The model receives prior completed tool output,
evidence IDs, remaining questions and command fingerprints, and may choose a
tool or explicitly stop. Each decision stores the exact sanitized model
messages and parsed response.

For autonomous assessments, `tokenBudget` is the maximum completion tokens per
model request (sent as `max_tokens`), not a whole-run limit. `maxTotalTokens`
sets the aggregate prompt-plus-completion budget for the run. The controller
reduces each request's completion allowance based on remaining total budget and
a conservative prompt-size estimate. Provider-reported prompt and completion
usage is authoritative for cumulative accounting; a response that exceeds the
remaining budget is persisted as rejected and is never dispatched.

Each persisted workflow task has a server-generated execution ID and an
idempotency key before dispatch. On application startup, tasks left in
`running` are marked `needs_review` with an audit event; their stored output is
preserved and they are never automatically re-dispatched because the backend
cannot prove whether an external operation completed before the crash. Queued
tasks remain eligible for normal recovery. This is safe at-most-once recovery,
not exactly-once execution across an external worker.

The stdio MCP adapter in `integrations/hexbounty-mcp` uses MCP 2025-06-18 and
authenticated user API-token requests to the backend. Its `execute_tool`
operation requires exact operator approval and calls the existing REST
execution API. The autonomous controller currently invokes the local typed
executor directly; routing it through that adapter would call back into the
same backend and would not support its approval policy. Do not describe
autonomous runs as MCP-executed until a non-circular worker transport is
implemented.
