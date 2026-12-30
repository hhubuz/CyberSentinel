#!/usr/bin/env bash
# CyberSentinel o'rnatuvchisi. Hackers Hub
set -euo pipefail
cd "$(dirname "$0")"

APP=/opt/cybersentinel
CONF=/etc/cybersentinel/cybersentinel.conf
BIN=/usr/local/bin/cybersentinel
LINK=/usr/bin/cybersentinel
UNIT=/etc/systemd/system/cybersentinel.service

say() { printf '\033[33m%s\033[0m\n' "$*"; }
die() { printf '\033[31mXato: %s\033[0m\n' "$*" >&2; exit 1; }

[[ $(uname -s) == Linux ]] || die "faqat Linux qo'llab-quvvatlanadi"
[[ $EUID == 0 ]] || die "sudo bash install.sh deb ishga tushiring"

missing=()
command -v python3 >/dev/null || missing+=(python3)
command -v nft >/dev/null || missing+=(nftables)
command -v ip >/dev/null || missing+=(iproute2)
if ((${#missing[@]})); then
  say "Kerakli paketlar o'rnatilmoqda: ${missing[*]}"
  if command -v apt-get >/dev/null; then
    apt-get update -qq && apt-get install -y "${missing[@]}"
  elif command -v dnf >/dev/null; then
    dnf install -y "${missing[@]/iproute2/iproute}"
  elif command -v pacman >/dev/null; then
    pacman -S --needed --noconfirm "${missing[@]/python3/python}"
  else
    die "bu paketlarni o'zingiz o'rnating: ${missing[*]}"
  fi
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || die "Python 3.9 yoki yangiroq versiya kerak"

rm -rf "$APP"
install -d -m 755 "$APP"
cp -r cybersentinel "$APP/"
find "$APP" -name __pycache__ -type d -prune -exec rm -rf {} +
chown -R root:root "$APP"
chmod -R u=rwX,go=rX "$APP"

# -I: root sifatida ishlaganda joriy papkadagi begona modullar yuklanmaydi.
cat >"$BIN" <<'EOF'
#!/bin/sh
exec python3 -I -B -c 'import sys; sys.path.insert(0, "/opt/cybersentinel"); from cybersentinel.cli import main; sys.exit(main())' "$@"
EOF
chmod 755 "$BIN"
# Ba'zi tizimlarda sudo /usr/local/bin papkasini qidirmaydi (sudoers: secure_path).
if [[ -L $LINK || ! -e $LINK ]]; then
  ln -sfn "$BIN" "$LINK"
fi
command -v cybersentinel >/dev/null || die "cybersentinel buyrug'i PATH ichida topilmadi, to'liq yo'li: $BIN"

install -d -m 700 "$(dirname "$CONF")"
if [[ -f $CONF ]]; then
  say "Eski sozlamalar saqlab qolindi: $CONF"
else
  install -m 600 packaging/cybersentinel.conf "$CONF"
  # Serverga SSH orqali kirgan administrator o'zini bloklab qo'ymasligi uchun.
  admin=$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p')
  if [[ $admin == *[.:]* && $admin != :* ]]; then
    sed -i "s/^allowlist =.*/allowlist = $admin/" "$CONF"
    say "Sizning SSH manzilingiz ishonchli ro'yxatga qo'shildi: $admin"
  fi
fi
"$BIN" check

if [[ -d /run/systemd/system ]]; then
  install -m 644 packaging/cybersentinel.service "$UNIT"
  systemctl daemon-reload
  systemctl enable cybersentinel >/dev/null 2>&1
  systemctl restart cybersentinel
  say "CyberSentinel o'rnatildi va ishga tushdi."
  echo "  Konsol:      sudo cybersentinel console"
  echo "  Veb-panel:   sudo cybersentinel panel"
else
  say "CyberSentinel o'rnatildi (systemd topilmadi)."
  echo "  Ishga tushirish: sudo cybersentinel run"
fi
echo "  Sozlamalar:  $CONF"
