#!/usr/bin/env bash
# Установка root-стороны netgate: хелпер применения + path-unit.
# Запускать один раз: sudo bash scripts/install-root.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "нужен root: sudo bash $0" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_USER="${SUDO_USER:-alex}"
HOME_DIR="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
STATE_DIR="$HOME_DIR/.config/netgate"

install -m 755 "$SRC_DIR/scripts/netgate-apply.py" /usr/local/sbin/netgate-apply.py
install -d -m 755 /var/lib/netgate
install -d -m 755 /var/log/xray

cat > /etc/systemd/system/netgate-apply.service <<EOF
[Unit]
Description=netgate: apply xray config (test, install, restart, rollback)
After=network-online.target xray.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/sbin/netgate-apply.py --config $STATE_DIR/xray.json
TimeoutStartSec=60
EOF

cat > /etc/systemd/system/netgate-apply.path <<EOF
[Unit]
Description=netgate: watch rendered xray config

[Path]
PathChanged=$STATE_DIR/xray.json
Unit=netgate-apply.service

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now netgate-apply.path
echo "установлено:"
echo "  /usr/local/sbin/netgate-apply.py"
echo "  /etc/systemd/system/netgate-apply.service"
echo "  /etc/systemd/system/netgate-apply.path  (следит за $STATE_DIR/xray.json)"
echo "дальше: .venv/bin/netgate apply"
