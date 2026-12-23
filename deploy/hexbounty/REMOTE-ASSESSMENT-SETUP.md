# Operator remote assessment setup

Use the existing run authorization and **Authorized lab assessment** form. This is a manual authorization declaration; no cloud account verification is performed.

1. Enter the exact owned/authorized target in the run's allowed assets. For a domain, approve that exact domain and its single pinned IPv4 address. Do not use subnets or wildcard targets.
2. Select **Owned remote lab** (or the applicable authorized assessment type), enter the target IPv4 and optional exact domain, allowed ports and paths, actual network interface and operator permission reference.
3. Enter testing-window start and expiry (at most four hours). Registration/execution is accepted only inside the active window. Specify the maximum operation count (1–16) and select only permitted methods. Each tool still requires separate exact approval. The operator must accept the fixed command/rate/time/output caps; this is not a network-packet counter.
4. Supply the ownership/authorization declaration and confirm provider requirements, including any notification/approval, have been satisfied. Obtain those permissions before registration or testing. Never paste credentials in declarations or notes.
5. Request a Heretic plan, inspect typed proposals, and approve exact fingerprints individually. Planning cannot grant permission or change target/ports/paths. Cancellation or scope revocation stops pending/active work; expiry, DNS changes and foreign redirects fail closed.
6. Review actual observations, distinguish fingerprints/hypotheses from verified findings, generate the report, and export JSON/Markdown/HTML. Unknown interrupted outcomes must be reconciled; retries use a new explicit proposal and approval.

External passive discovery is disabled. The existing Subfinder mediator is an owned, nonforwarding `.test` fixture only. An external provider would require explicit operator approval of provider/service terms, credentials stored outside UI/model context, and data-sharing permissions, plus a reviewed controlled mediator configuration. Do not point the fixture adapter at an arbitrary public proxy or send domain data to a third party merely because it is reachable.

Nmap uses bounded unprivileged TCP checks; Curl/OpenSSL use exact approved ports/paths and certificate validation; HTTPx and reviewed Nuclei are HTTP-only in this release. Use Curl/OpenSSL for approved TLS checks. Missing tools fail closed; installation and privilege escalation are never automatic.

No remote target or testing window was supplied for this release acceptance. Local fixtures and regression tests do not constitute online acceptance.
