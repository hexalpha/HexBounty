# Owned remote lab prerequisites

Checked 2026-11-09. **Preparation only; no account, target, deployment or remote testing is authorized by this document.**

## Free or low-cost provider option

Use a dedicated operator-owned AWS EC2 VM or Lightsail Linux instance. The offline gate accepts `aws-ec2` and `aws-lightsail` under the reviewed AWS policy; other providers require their own policy review before extending this preparation.

| Option | Published base price | Resources | Condition |
|---|---:|---|---|
| Eligible AWS Free Tier credits | Potentially $0 while applicable credits cover usage | Choose a supported VM | Account/service eligibility and remaining credits must be checked by the operator; not guaranteed |
| Lightsail Linux with IPv4, 2 GB | US$12/month maximum base plan | 2 vCPU, 2 GB RAM, 60 GB SSD, 3 TB transfer allowance | Proposed low-cost single-user lab size |
| Lightsail Linux with IPv4, 4 GB | US$24/month maximum base plan | 2 vCPU, 4 GB RAM, 80 GB SSD, 4 TB transfer allowance | Additional host/VPN memory headroom |

These sizes are planning allowances for this bundle, not measured remote benchmarks. Its containers cap Juice Shop at 1 GB/1 CPU and the edge at 128 MB/0.5 CPU; the OS, rootless engine and VPN need additional capacity. Avoid the 512 MB and 1 GB plans for these unchanged limits. The bundle needs no managed database, paid load balancer or purchased domain. Budget separately for tax, excess transfer, optional snapshots and unattached addresses; verify the selected region/checkout.

AWS lists the plans and hourly billing with monthly caps in its [bundle table](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-bundles.html). Its [billing FAQ](https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-frequently-asked-questions-faq-billing-and-account-management.html) says former short-term Lightsail trial offers are no longer available to new customers, describes up to US$200 Free Tier credits, and states that stopped instances still accrue charges. Do not assume a historic three-month trial applies. The operator must approve cost and account terms; this task creates or deletes no provider resources.

## Exact technical prerequisites

1. A dedicated Linux VM supporting the selected reviewed image architecture, rootless Docker Engine/Compose v2, user namespaces/subuid/subgid and cgroup-v2 resource limits. Use 2 vCPU, at least 2 GB RAM and at least 20 GB available disk as the proposed lab allowance; 4 GB RAM provides headroom. This is the remote target only; keep Heretic on Kali.
2. An operator-managed private VPN from Kali to one exact RFC1918 IPv4 on the VM, with known Kali route/interface and one tester /32. Application ports **8080 and 8443 must be reachable only through that private path**, protected by host/provider rules; no public application ingress. VPN/management rules are separate and explicitly operator-controlled. No production peering, production data or instance-role credentials; disable cloud metadata access.
3. Reviewed lowercase 64-character SHA-256 digests for `bkimminich/juice-shop` and `nginxinc/nginx-unprivileged`, compatible with the chosen architecture. Record their provenance. Registry/image existence, writable volume ownership and actual image startup still require operator-side verification; syntax checks do not prove them. [Official Juice Shop run/image guidance](https://help.owasp-juice.shop/part1/running.html).
4. The remote external Docker volume `hexbounty-owned-juice-shop-tls`, containing `server.crt` and `server.key`, with the key readable only by container UID 101 (0400). Certificate SAN must cover the exact approved IP/domain; register its public CA in the existing scoped CA field or use an already trusted certificate. Never disable TLS verification or copy the private key into HexBounty reports/model context.
5. `.env` containing only the two reviewed digests and `TARGET_BIND_IP`, exactly matching the approved private target. `authorization.json` must contain owner/resource/permission references, separate deployment/testing approval, resolved notification disposition, a timezone-aware active window no longer than four hours, target, tester /32 and exact permitted methods. Never put credentials in these references.
6. Run the offline commands in README. Only after operator approval may the operator deploy on the **dedicated remote rootless context**, not the HexBounty candidate context. Then confirm health, firewall/VPN and certificate validation from the authorized tester inside its approved window before any assessment.
7. Register an `OWNED_REMOTE_LAB` run with exact allowed assets/IP/domain, ports `[8080,8443]`, paths `['/']`, permitted adapters, maximum operations (1–16), start/expiry and provider confirmation. Manual mode launches each selected action; assisted mode approves the initial plan; autonomous mode dispatches only bound, backend-validated plan steps after initial operator authorization. The supplied offline plan covers bounded Nmap, root Curl, OpenSSL and reviewed HTTP Nuclei only. HTTPx or any additional method needs separate explicit scope approval. External Subfinder/passive provider traffic remains disabled without provider and data-sharing approval plus a reviewed mediator.

## Required provider and owner permissions

AWS's current [penetration-testing policy](https://aws.amazon.com/security/penetration-testing/) lists EC2 and Lightsail resources among services that customers may assess without prior AWS approval, within policy. That does **not** authorize another person's application or AWS infrastructure itself. Obtain the resource/application owner's explicit approval and confirm account/organization rules and third-party restrictions.

All C2 testing requires prior AWS approval; covert adversarial simulations have additional approval requirements. DoS/DDoS, flooding and other prohibited activities are outside this bundle. This plan does not include C2, stress testing or destructive techniques. For an ordinary permitted customer-owned lab, record why prior AWS notification is not required; if the actual service/account/method requires it, retain the approval/notification reference before deployment/testing. Changing providers or scope requires a fresh review, not an inferred permission.

Missing now: operator-owned resource, reviewed image digests, VPN/firewall, TLS volume, exact target, scope/window, deployment/testing approvals and verified credit/billing eligibility. **Remote acceptance NOT RUN.**
