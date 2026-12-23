#!/bin/sh
# Review then run locally with sudo. No sudoers, setuid, Docker access or network capability.
set -eu
[ "$(id -u)" = 0 ] || { echo 'Run this reviewed script as administrator.' >&2; exit 1; }
repo=/path/to/HexBounty
operator_uid=$(id -u hex)
if ! id hexbounty-ai >/dev/null 2>&1; then useradd --system --user-group --home-dir /var/lib/hexbounty-ai --shell /usr/sbin/nologin hexbounty-ai; fi
[ "$(id -u hexbounty-ai)" != "$operator_uid" ]
install -d -o root -g root -m 0755 /opt/hexbounty-ai /etc/hexbounty-ai/profiles
for file in cli_worker.py cli_profiles.py cli_guard.py terminal_guard.py browser_guard.py netguard.py; do
 install -o root -g root -m 0644 "$repo/integrations/hexbounty-kali-host-agent/$file" /opt/hexbounty-ai/
done
install -d -o hexbounty-ai -g hexbounty-ai -m 0700 /var/lib/hexbounty-ai
# Socket group permits only the existing hex operator to connect; no Docker group.
cat > /etc/systemd/system/hexbounty-ai-worker.service <<EOF
[Unit]
Description=HexBounty dedicated non-root reviewed CLI worker
[Service]
User=hexbounty-ai
Group=hex
UMask=0007
RuntimeDirectory=hexbounty-ai
RuntimeDirectoryMode=0750
ExecStart=/usr/bin/python3 /opt/hexbounty-ai/cli_worker.py --operator-uid $operator_uid --socket /run/hexbounty-ai/runner.sock --state /var/lib/hexbounty-ai --profiles /etc/hexbounty-ai/profiles
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
RestrictSUIDSGID=yes
ReadWritePaths=/var/lib/hexbounty-ai
MemoryMax=256M
TasksMax=32
CPUQuota=100%
KillMode=control-group
TimeoutStopSec=5
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now hexbounty-ai-worker.service
echo 'Dedicated worker installed. No target/network execution rights were granted.'
