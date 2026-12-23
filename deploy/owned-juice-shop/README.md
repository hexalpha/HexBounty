# Owned Juice Shop bundle — NOT DEPLOYED

This is an offline, repeatable preparation for a dedicated operator-owned EC2 or Lightsail lab. It never provisions a provider resource or runs a security tool. Current costs, technical prerequisites and permissions are documented in [PREREQUISITES.md](PREREQUISITES.md).

The intentionally vulnerable application has no published port and is attached to an internal Docker network. An unprivileged Nginx edge exposes only the declared private VPN address on 8080/8443. Container capabilities, memory, CPUs and process counts are restricted; the TLS volume is external and contains no bundled secrets. Project/volume names are separate from HexBounty. Host/provider firewall and VPN configuration remain operator responsibilities.

## Offline validation

```sh
python3 -m unittest discover -s deploy/owned-juice-shop -p 'test*.py'
```

After the operator supplies their own `.env` and `authorization.json` in this directory:

```sh
python3 preflight.py --env-file .env --authorization authorization.json --phase deployment
python3 gate.py authorization.json --phase deployment
docker --context REMOTE_ROOTLESS_CONTEXT compose --env-file .env -f compose.yml config --quiet
```

The preflight validates field/digest syntax, exact private binding, active authorization window and separate phases; it makes no registry, cloud or target request. Unknown phases and malformed domains are rejected. Missing/blank examples fail closed. `docker compose config` renders configuration only; it does not validate image contents, start services, populate TLS, or prove ownership/network isolation.

Do not substitute the HexBounty candidate daemon for `REMOTE_ROOTLESS_CONTEXT`. There is no automatic deployment command. A human must approve the concrete resource, costs, permissions, image digests, private routing and certificate before deployment. No cleanup/prune/volume-deletion command is prescribed.

## Before testing

Run `python3 gate.py authorization.json --phase testing` separately: deployment approval is not testing approval. Then use the existing authenticated HexBounty `OWNED_REMOTE_LAB` setup, exact pinned IPv4/domain, paths, methods, window and limits. Current runtime supports manual owner/provider declarations; no automated cloud-ownership portal is needed. Domain resolutions must remain exactly the pinned IPv4; TLS verification and redirect blocking remain enforced. The LLM cannot register/approve/expand scope.

The reviewed example plan permits only bounded unprivileged Nmap, root Curl, verified OpenSSL and reviewed HTTP-only Nuclei on 8080/8443. The application path is `/`; no subnet scans, brute force, stress tests, C2, arbitrary shell or destructive actions are authorized. HTTPx is typed and HTTP-only; extra methods require explicit scope approval.

External passive discovery is disabled. The supplied Subfinder mediator is a nonforwarding owned `.test` fixture, not a general forward proxy. Guarded Subfinder cannot bypass it using direct SQL, DNS UDP or Unix sockets. An external provider needs separate approved credentials/data-sharing terms and reviewed mediation; discovered names never become active scope.

## Validation status

Unit tests and synthetic Compose rendering are executable locally without pulls or deployment. Real image compatibility, TLS volume permissions, remote VM/VPN/firewall behavior and online end-to-end acceptance remain **NOT RUN** until the operator supplies the missing prerequisites. No public demo, shared lab or reachable IP is implicitly authorized.

## Non-destructive pause

After preserving evidence, an authorized operator can pause only this dedicated project with `docker --context REMOTE_ROOTLESS_CONTEXT compose --env-file .env -f compose.yml stop`. This preserves named training/log/TLS volumes and is not a provider-resource deletion or a billing-stop guarantee. Do not use volume deletion, pruning, or a HexBounty candidate context for this lab. No remote pause or cleanup command was executed during preparation.


## Health diagnostics

The application health check uses Node's built-in HTTP client on its own loopback port 3000 (30-second interval, 5-second deadline, 90-second startup allowance). The TLS edge starts after application health succeeds. Its `nginx -t` health check validates configuration and readable certificate/key files; it does not prove remote reachability or upstream response. After deployment is authorized, inspect only this project with `docker --context REMOTE_ROOTLESS_CONTEXT compose --env-file .env -f compose.yml ps` and `logs --tail 100`. Do not publish unredacted logs. Image digest compatibility and actual VPN/TLS reachability still need operator-host validation; offline rendering cannot establish them.
