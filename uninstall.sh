#!/usr/bin/env bash
# CyberSentinel'ni o'chirish. Sozlamalar va hodisalarni ham o'chirish: --purge
set -euo pipefail
[[ $EUID == 0 ]] || { echo "sudo bash uninstall.sh"; exit 1; }

if [[ -d /run/systemd/system ]]; then
  systemctl disable --now cybersentinel 2>/dev/null || true
fi
nft delete table inet cybersentinel 2>/dev/null || true
rm -f /etc/systemd/system/cybersentinel.service /usr/local/bin/cybersentinel
if [[ -L /usr/bin/cybersentinel ]]; then
  rm -f /usr/bin/cybersentinel
fi
rm -rf /opt/cybersentinel
if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
fi
if [[ ${1:-} == --purge ]]; then
  rm -rf /etc/cybersentinel /var/lib/cybersentinel
  echo "CyberSentinel to'liq o'chirildi."
else
  echo "CyberSentinel o'chirildi. Sozlamalar va hodisalar saqlab qolindi, ularni ham o'chirish: sudo bash uninstall.sh --purge"
fi
