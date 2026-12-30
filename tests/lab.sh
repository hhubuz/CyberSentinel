#!/usr/bin/env bash
# Yopiq labda haqiqiy hujumlar bilan sinash.
# Ikkita ajratilgan tarmoq maydoni yaratiladi: "hujumchi" va "himoyachi".
# Paketlar shu kompyuterdan tashqariga chiqmaydi, oxirida hammasi o'chiriladi.
#
# Kerak: sudo apt install nmap hping3 hydra openssh-server iputils-ping curl
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
[[ $EUID == 0 ]] || { echo "sudo bash tests/lab.sh"; exit 1; }
for tool in ip nft nmap hping3 hydra ping curl python3; do
  command -v "$tool" >/dev/null || { echo "Topilmadi: $tool"; exit 1; }
done

A=cs-attacker V=cs-victim
VIP=198.51.100.10 AIP=198.51.100.66 GW=198.51.100.1
TMP=$(mktemp -d)
export CYBERSENTINEL_STATE=$TMP/state CYBERSENTINEL_SOCKET=$TMP/run/control.sock
passed=0 failed=0
pids=()

# shellcheck disable=SC2317,SC2329
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
  sleep 1.5
  ip netns pids $A 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns pids $V 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns del $A 2>/dev/null
  ip netns del $V 2>/dev/null
  rm -rf "$TMP"
}
trap cleanup EXIT

attacker() { ip netns exec $A "$@"; }
victim() { ip netns exec $V "$@"; }
sentinel() { victim python3 -m cybersentinel --config "$TMP/lab.conf" "$@"; }
console() { sentinel exec "$@"; }
check() {
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  OK    $name"
    passed=$((passed + 1))
  else
    echo "  XATO  $name"
    failed=$((failed + 1))
  fi
}
seen() { sleep 1; console "events 100 $1" | grep -q "$AIP"; }
unseen() { sleep 1; ! console "events 100 $1" | grep -q "$AIP"; }
blocked() { sleep 0.5; console blocked | grep -q "$AIP"; }
reaches() { attacker ping -c 2 -i 0.3 -W 1 $VIP; }
cut_off() { ! reaches; }
web_ok() { attacker curl -s --noproxy '*' -m 3 "http://$VIP:8000/"; }
reset() { console "unblock $AIP"; }

ip netns add $A
ip netns add $V
ip link add csa0 netns $A type veth peer name csv0 netns $V
attacker ip addr add $AIP/24 dev csa0
victim ip addr add $VIP/24 dev csv0
attacker ip link set csa0 up
victim ip link set csv0 up
attacker ip link set lo up
victim ip link set lo up
victim ip route add default via $GW

mkdir -p "$TMP/www" /run/sshd
echo ok >"$TMP/www/index.html"
: >"$TMP/access.log"
: >"$TMP/auth.log"
victim python3 -m http.server 8000 --directory "$TMP/www" >/dev/null 2>&1 &
pids+=($!)
if command -v sshd >/dev/null; then
  ssh-keygen -q -t ed25519 -N '' -f "$TMP/hostkey"
  victim "$(command -v sshd)" -D -e -h "$TMP/hostkey" -o PasswordAuthentication=yes -o PidFile=none 2>&1 |
    while IFS= read -r line; do
      printf '%s lab sshd[1]: %s\n' "$(LC_ALL=C date '+%b %e %H:%M:%S')" "${line%$'\r'}" >>"$TMP/auth.log"
    done &
fi

cat >"$TMP/lab.conf" <<EOF
[general]
mode = protect
profile = standard
trap_ports = 2323
[ban]
duration = 5m
[ssh]
log = $TMP/auth.log
[web]
logs = $TMP/access.log
[limits]
icmp_flood = 20/5
EOF
sentinel run --headless >"$TMP/log" 2>&1 &
pids+=($!)
for _ in {1..40}; do [[ -S $CYBERSENTINEL_SOCKET ]] && break; sleep 0.25; done
[[ -S $CYBERSENTINEL_SOCKET ]] || { cat "$TMP/log"; exit 1; }

echo "Oddiy foydalanish"
attacker ping -c 4 -i 0.5 $VIP >/dev/null
for _ in {1..30}; do web_ok >/dev/null; done
check "oddiy ping va veb-so'rovlar hujum deb topilmadi" test "$(console events)" = "Hodisa yo'q"

echo "Port skanerlash (nmap -sS)"
attacker nmap -sS -Pn -n -T4 -p 1-1000 --max-retries 1 --host-timeout 15s $VIP >/dev/null
check "aniqlandi" seen PORT_SCAN
check "bloklandi" blocked
check "ping o'tmaydi" cut_off
reset >/dev/null
check "blokdan chiqarilgach aloqa tiklandi" reaches

echo "Yashirin skanerlash (nmap -sX, -sN)"
attacker nmap -sX -Pn -n -T4 -p 20-60 --max-retries 1 --host-timeout 10s $VIP >/dev/null
check "aniqlandi" seen STEALTH_SCAN
check "bloklandi" blocked
reset >/dev/null

echo "UDP skanerlash (nmap -sU)"
console "limit port_scan 14/10" >/dev/null
attacker nmap -sU -Pn -n -T4 -p 100-160 --max-retries 0 --host-timeout 15s $VIP >/dev/null
check "bloklandi" blocked
reset >/dev/null

echo "Ping flood (ping -f)"
attacker ping -f -c 500 -W 1 $VIP >/dev/null 2>&1
check "aniqlandi" seen ICMP_FLOOD
check "bloklandi" blocked
reset >/dev/null

echo "SYN flood (hping3)"
attacker hping3 -S -p 8000 -i u500 -c 2000 $VIP >/dev/null 2>&1
check "aniqlandi" seen SYN_FLOOD
check "bloklandi" blocked
reset >/dev/null

echo "Tuzoq port"
attacker nmap -sT -Pn -n -p 2323 $VIP >/dev/null
check "aniqlandi va bloklandi" blocked
reset >/dev/null

if command -v sshd >/dev/null; then
  echo "SSH parol terish (hydra)"
  printf '%s\n' 123456 password qwerty admin root toor letmein 111111 >"$TMP/words"
  attacker timeout 40 hydra -I -t 4 -l root -P "$TMP/words" "ssh://$VIP" >/dev/null 2>&1
  check "aniqlandi" seen SSH_BRUTE
  check "bloklandi" blocked
  reset >/dev/null
fi

echo "Veb-hujum (jurnal orqali)"
for query in "/?id=1%27%20OR%20%271%27=%271" "/?q=%3Cscript%3Ealert(1)%3C/script%3E" "/?f=../../../etc/passwd"; do
  printf '%s - - [01/Jan/2026:10:00:00 +0000] "GET %s HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n' $AIP "$query" >>"$TMP/access.log"
done
check "aniqlandi" seen WEB_ATTACK
check "bloklandi" blocked
reset >/dev/null

echo "Xavfsizlik choralari"
check "shlyuzni bloklab bo'lmaydi" bash -c "! ip netns exec $V env CYBERSENTINEL_SOCKET=$CYBERSENTINEL_SOCKET python3 -m cybersentinel --config $TMP/lab.conf exec 'block $GW'"
console "allow add $AIP" >/dev/null
attacker nmap -sS -Pn -n -T4 -p 1-200 --max-retries 1 $VIP >/dev/null
check "ishonchli manzil bloklanmadi" reaches
console "allow del $AIP" >/dev/null
console "mode monitor" >/dev/null
attacker nmap -sS -Pn -n -T4 -p 1-200 --max-retries 1 $VIP >/dev/null
check "kuzatish rejimida bloklanmadi" reaches
console "mode protect" >/dev/null
console "block $AIP 1m" >/dev/null
check "mavjud bo'lgan veb-xizmat ham yopildi" bash -c "! ip netns exec $A curl -s --noproxy '*' -m 2 http://$VIP:8000/"
[[ -n ${KEEP:-} ]] && { console status; console "events 30"; console top; cat "$TMP/log"; }

pkill -TERM -f "cybersentinel --config $TMP/lab.conf run"
for _ in {1..20}; do [[ -S $CYBERSENTINEL_SOCKET ]] || break; sleep 0.25; done
sleep 1
check "to'xtatilganda firewall qoidalari o'chdi" bash -c "! ip netns exec $V nft list table inet cybersentinel"

echo
echo "O'tdi: $passed, xato: $failed"
((failed == 0))
