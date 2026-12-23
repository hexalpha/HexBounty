# Owned native web fixtures (V9)

These are intentionally vulnerable **local rootless development fixtures**, never a remote authorization. No cloud account, external target, paid service or external discovery provider is configured by these scripts. Target application networks are internal; only unprivileged nginx edges publish randomly allocated **127.0.0.1** ports. Application containers have no Internet egress. Config bind mounts are read-only; no private host home, agent socket or production data is mounted.

Prerequisites: existing rootless Docker context `rootless`, cgroup v2, available reviewed pinned images, Python 3 standard library, and approximately 4 GiB additional free RAM/10 GiB disk for the three fixtures (plus the existing HexBounty/model allowance). Caps: Juice 1 GiB/128 PIDs; WebGoat 1.5 GiB/192 PIDs/one CPU, JVM heap 768 MiB; MariaDB 512 MiB/128 PIDs; DVWA 256 MiB/64 PIDs; each edge 128 MiB/32 PIDs/half CPU. Actual readiness is recorded in `docs/phase90-evidence/deployment.json`.

## Reviewed images

- Juice Shop: `bkimminich/juice-shop@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b`
- DVWA: `ghcr.io/digininja/dvwa@sha256:8029450682bd70e2e8cd1ffe8e46dd1885ff2a913296091cebfa8ba0a7d36498`
- MariaDB: `mariadb@sha256:d769e37960821dfdcf096954f6e7ac89f747e116c1bba98e48edd265dfc7deae`
- WebGoat base: `webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a`
- nginx: `nginx@sha256:713fc2ebfd92e8217db451477182ee91944b123d2b1ee9fd5a8c6e91ca6c3a11`

`Dockerfile.webgoat` changes only the upstream health probe, which invokes absent curl. The derived image uses already installed non-root Bash and an exact localhost HTTP check. Build without network:

```sh
docker --context rootless build --network none -f deploy/owned-web-labs/Dockerfile.webgoat -t local/hexbounty-owned-webgoat:v9-health deploy/owned-web-labs
python3 deploy/owned-web-labs/setup_native.py
python3 deploy/owned-web-labs/init_accounts.py
```

The setup script provisions/reuses DVWA and WebGoat; the already provisioned Juice Shop is `hexbounty-v9-owned-juice`, accessed through `hexbounty-v9-owned-edge`. For a separate remote Juice deployment use `../owned-juice-shop`, after all operator gates; these local native setup scripts are not remote deployment tools. Inspect current ports with `docker --context rootless port <edge-name> 8080`; never assume recorded ports remain assigned after a replacement.

Account initialization creates tables/inserts one fixture user only when the owned DVWA database is empty. It never calls destructive setup/reset endpoints. WebGoat creates a unique fixture account once. Generated account/session files live under `~/.local/share/hexbounty/phase90-labs` (directory 0700/files 0600); do not publish them or import credentials into model context. Existing accounts/progress are reused. Challenge acceptance cannot be repeated as a false→true transition once solved without a separately authorized fresh fixture/account; no progress reset is included.

## Retention and safe stop

Container writable layers and database contents are retained. Stop only named fixture containers with `docker --context rootless stop <fixture-name>` when finished. Do not remove containers, volumes or networks to rerun acceptance. The original WebGoat container with its broken upstream health probe remains stopped and preserved as `hexbounty-v9-webgoat-original-healthcheck`. The candidate PostgreSQL is a separate container and is never managed by this bundle.

These edges use local HTTP for isolated fixture acceptance; the custom website fixture additionally tests real verified HTTPS. An external deployment requires exact owned target, paths/ports, approved methods, request limits, active window, owner declaration, provider permission/notification disposition, private ingress and valid TLS. See `../owned-juice-shop/PREREQUISITES.md`. No external deployment or scans have occurred. Existing local infrastructure has no additional provider charge; no free-tier eligibility or price is promised.

## Verification contracts

Juice completion uses the [official challenge-status API](https://pwning.owasp-juice.shop/companion-guide/latest/part4/integration.html); normal Score Board navigation triggers its real objective. WebGoat checks the exact named assignment before/after its approved benign form POST. DVWA Low and High genuinely execute the harmless DOM marker; Impossible denies it. The secure custom fixture escapes the same input. Selecting a catalogue entry grants no authority and never directly updates vendor progress. CAPTCHA/CSRF protections are not bypassed.
