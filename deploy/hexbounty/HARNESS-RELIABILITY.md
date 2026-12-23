# Local harness reliability

The two historical exit-143 records remain **unattributed**. A successful rerun does not identify or resolve their original signal source. `docs/reliability-evidence/forensics.json` records inspected kernel/OOM, user-service, Docker and runner evidence and their retention limits.

Use the fixed-job supervisor for new local acceptance runs:

```sh
HEXB_ACCEPTANCE_EVIDENCE_DIR=/absolute/local/evidence \
  python3 deploy/hexbounty/scripts/harness_runner.py local-acceptance \
  --record /absolute/local/evidence/supervisor.json

HEXB_LAB_TEST_EVIDENCE_FILE=/absolute/local/evidence/isolated-pipeline.json \
  python3 deploy/hexbounty/scripts/harness_runner.py isolated-pipeline \
  --record /absolute/local/evidence/isolated-supervisor.json
```

Only these two owned-local jobs are exposed. No caller shell text or remote target is accepted by the CLI. The runner never retries. It records start/final times, raw child return code, signal, reason, process group and cleanup state. SIGTERM/SIGINT delivered to the supervisor include Linux sender PID/UID/code. A signal delivered directly to its child is recorded as child signal death with sender unknown. SIGKILL cannot be caught; a start-only receipt needs external diagnosis, not automatic retry.

The supervisor creates a separate owned process session, restores the child's signal mask before exec, forwards cancellation only to that session, permits bounded cleanup, then terminates remaining owned descendants. WNOWAIT reserves the leader PID through cleanup to prevent group-ID reuse. Successful leader exit cannot hide live background descendants. Failed cleanup or an orphaned-descendant condition prevents CLI success. Receipt paths resolve before the Go job changes directory.

Each supervised job has a 600-second total budget. The isolated Go test uses `-timeout=6m`; its model poll now allows 270 seconds around the 240-second inference bound, replacing the contradictory 130-second test deadline. These corrected bounds are **not evidence** that the old failures were timeouts.

Fixture revocation uses a three-second HTTP timeout instead of the normal sixty-second API timeout. A durable `cleanup.json` records acknowledgement and fixture closure, including failures; incomplete cleanup makes acceptance fail. An unreachable backend cannot be silently reported as a revoked lease. Existing host scope expiry, DNS checks and duplicate claims remain authoritative.

Focused tests use only owned child processes and loopback HTTP fixtures:

```sh
python3 -m unittest discover -s deploy/hexbounty/scripts -p 'test*.py'
```

## Stabilization updates

Each receipt has a generated execution ID, observed supervisor/child identities, process-group/session IDs, start ticks, bounded ancestry and parent-at-start/finish snapshots. That ID is passed to owned child jobs and retained in assessment, cleanup and disposable integration artifacts. Arguments and environment contents are not logged.

Parent disappearance, reparenting, PID reuse or zombie state fails the supervised job closed and triggers owned-session cleanup. Observed lifecycle changes do not identify the historical SIGTERM source. Raw child return code stays separate from CLI outcome: timeout returns 124, operator cancellation 130, observed external signal 128+signal, and parent loss/orphan/incomplete cleanup nonzero. A child that handles SIGTERM and exits zero cannot turn a timeout into success.

Fixed CLI jobs allow ten seconds of cleanup grace. Repeated local assessment starts observe the host's durable global budget read-only before proposing a dispatch; the host still independently validates every approval and rate limit. There is no retry after failure or unknown completion.
