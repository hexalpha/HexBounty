# V8 candidate and owned website acceptance

Build the backend for the existing Alpine candidate with `CGO_ENABLED=0 go build`.
A host glibc-linked binary cannot start in this image. Build frontend assets with
its installed tools, copy the static executable and dist contents to a private
build directory, and use Dockerfile.phase80 with `--network none`. Deploy only
compose.phase47.yml plus compose.phase80.yml, with `--no-deps --pull never app`.
Do not replace volumes or reset the database.

The owned-loopback workflow is `python3 deploy/hexbounty/scripts/harness_runner.py
website-acceptance --record docs/phase80-evidence/supervisor.json` (one shell line).
It creates new assessment records and private temporary fixtures, then revokes its
own leases. It does not authorize remote testing. Never replay UNKNOWN operations.

Website browser evidence uses network-denied, JavaScript-disabled offline DOM
rendering of HTTP content fetched by the exact-scope client. It does not provide
interactive SPA authentication. Operators may supply a private session header;
it is excluded from model context and exported evidence. The automatic training
verifier supports only the reviewed owned `parameter-role-v1` fixture. General
Juice Shop, WebGoat and DVWA challenge solvers are not implemented.

For a remote owned Juice Shop instance, use deploy/owned-juice-shop/PREREQUISITES.md
and its preflight/gate first. Supply exact target, allowed ports and paths,
permitted methods, time window, request limit and ownership declaration. Provider
notification/approval remains the operator's responsibility. No provider account,
credentials or approved target are configured by this acceptance. External passive
services remain disabled without separately approved providers and data sharing.
