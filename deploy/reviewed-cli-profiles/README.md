# Reviewed metadata profiles

The operator completed the reviewed administrator install. All thirteen JSON recipes and both guards match the plan hashes and are root-owned mode 0644. All 23 protected profiles (ten original plus thirteen new) passed real UID 996 execution through the protected service. See `docs/final-unified-evidence/installation-after-operator.json`, `worker-23.json` and `inventory-after-install.json`.

These are fixed version/identity metadata profiles, not general scan integrations. The new profiles cover Nuclei, Subfinder, Whois, FFUF, Gobuster, Feroxbuster, Nikto, WhatWeb, Wafw00f, SSLscan, Testssl.sh, Tcpdump and Wireshark. Dig's staged recipe remains excluded because it initializes sockets under kernel network denial. Existing scoped DNS adapters remain separate.

The guards allow only checked character-device `/dev/null` redirection, trusted read-only Nikto package data, and `GOMAXPROCS=2`. Network/private-file denial, fixed argv, output/CPU/time limits and the non-root worker remain. No accounts, services or network configuration are created by installation.

Read-only audit:

```sh
/usr/bin/python3 -I /path/to/HexBounty/deploy/reviewed-cli-profiles/install.py --check
```

For provisioning another reviewed development environment, an administrator can run the same script with `--install` from the normal desktop terminal. It validates exact hashes and previous destination contents, backs up existing files privately, and installs atomically. It does not restart or recreate the worker. Do not pass administrator credentials through the application PTY or chat.

The application reads current profile registration from protected files independently of cached executable discovery. Installed profiles, execution receipts and native application connectivity remain separate states. The current operator installation backup is `/var/backups/hexbounty-profiles-20261112-151652`.
