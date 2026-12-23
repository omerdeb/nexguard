#!/bin/sh
# NexGuard ek bileşenleri: paket algılayıcı, engel yardımcısı ve TCP tuzağı. root olarak çalıştırın.
# Panelin kendisi /opt/nexguard altında ve nexguard.service olarak kurulu olmalı.
set -eu

MODE=install
for arg in "$@"; do
  case "$arg" in
    -h|--help)
      cat <<'EOF'
Usage: kur.sh [--dry-run|--check]

Installs the NexGuard auxiliary components (requires root).

Options:
  -h, --help             Show this help and exit.
  -n, --dry-run, --check Verify required files and print the actions without
                         modifying the system.
EOF
      exit 0
      ;;
    -n|--dry-run|--check)
      MODE=dry-run
      ;;
    *)
      echo "kur.sh: unknown option: $arg" >&2
      echo "Try 'kur.sh --help' for usage." >&2
      exit 2
      ;;
  esac
done

cd "$(dirname "$0")"

REQUIRED_FILES="nexguard-engel nexguard-sensor.service nexguard-engel.service nexguard-engel.path nexguard-engel.timer nexguard-tcptuzak.service"
for f in $REQUIRED_FILES; do
  if [ ! -f "$f" ]; then
    echo "kur.sh: missing required file: $f" >&2
    exit 1
  fi
done

run() {
  if [ "$MODE" = "dry-run" ]; then
    printf 'dry-run:'
    printf ' %s' "$@"
    printf '\n'
  else
    "$@"
  fi
}

run install -m 0755 -o root -g root nexguard-engel /usr/local/sbin/nexguard-engel
run install -d -m 0755 /etc/nexguard
if [ -f /etc/nexguard/izinli ]; then
  if [ "$MODE" = "dry-run" ]; then
    echo "dry-run: keep /etc/nexguard/izinli"
  fi
else
  if [ "$MODE" = "dry-run" ]; then
    echo "dry-run: create /etc/nexguard/izinli if missing"
  else
    printf '# Asla engellenmeyecek IP/ağlar, satır başına bir tane (ör. 203.0.113.7 veya 198.51.100.0/24)\n' > /etc/nexguard/izinli
  fi
fi
for u in nexguard-sensor.service nexguard-engel.service nexguard-engel.path nexguard-engel.timer nexguard-tcptuzak.service; do
  run install -m 0644 "$u" /etc/systemd/system/"$u"
done
run systemctl daemon-reload
# TCP tuzağı panelden açılana kadar hiçbir port dinlemez.
run systemctl enable --now nexguard-sensor.service nexguard-engel.path nexguard-engel.timer nexguard-tcptuzak.service
if [ "$MODE" = "install" ]; then
  echo "Kuruldu. Algılayıcı: systemctl status nexguard-sensor  |  Engel: nft list table inet nexguard  |  TCP tuzağı: systemctl status nexguard-tcptuzak"
  echo "Not: tuzak portlarının dışarıdan ulaşılabilmesi için güvenlik duvarında açılması gerekir (ör. ufw allow 2323/tcp)."
fi
