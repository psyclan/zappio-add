#!/bin/bash
# Zappio hemma – installation on Proxmox VE. Run as root on the Proxmox host (Shell in the web UI):
#
#   bash -c "$(curl -fsSL https://psyclan.github.io/zappio-add/home/install.sh)"
#
# Creates an unprivileged Debian 12 LXC (1 core, 512 MB, 4 GB), installs Node.js, Tailscale and
# Zappio hemma, and starts the service. Then logs in to Tailscale and turns on Funnel (https).
# Settings can be changed with environment variables, e.g. CTID=150 STORAGE=local-lvm BRIDGE=vmbr0.
set -euo pipefail
BASE="${ZH_BASE:-https://psyclan.github.io/zappio-add/home}"
say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mFel: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "kör som root på Proxmox-värden"
command -v pct >/dev/null || die "pct saknas – det här skriptet körs på Proxmox-värden, inte i en container"

CTID="${CTID:-$(pvesh get /cluster/nextid)}"
HOSTNAME="${CT_HOSTNAME:-zappio-home}"
BRIDGE="${BRIDGE:-vmbr0}"
if [ -z "${STORAGE:-}" ]; then
  if pvesm status -content rootdir 2>/dev/null | awk 'NR>1{print $1}' | grep -qx local-lvm; then STORAGE=local-lvm
  else STORAGE=$(pvesm status -content rootdir | awk 'NR>1{print $1; exit}'); fi
fi
TSTORE="${TEMPLATE_STORAGE:-local}"
[ -n "$STORAGE" ] || die "hittade ingen lagring för containrar"

echo "Zappio hemma installeras som container $CTID ($HOSTNAME) på $STORAGE, nätverk $BRIDGE (DHCP)."
read -r -p "Fortsätt? [J/n] " ok </dev/tty || true
case "${ok:-j}" in [nN]*) echo "Avbrutet."; exit 0 ;; esac

say "Hämtar filer"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for f in server.mjs admin.html zappio-home zappio-home.service SHA256SUMS; do curl -fsSL "$BASE/$f" -o "$tmp/$f"; done
(cd "$tmp" && sha256sum -c --quiet SHA256SUMS) || die "filerna stämmer inte med kontrollsummorna"

say "Debian 12-mall"
pveam update >/dev/null
TMPL=$(pveam available --section system | awk '{print $2}' | grep -E '^debian-12-standard_.*_amd64\.tar\.zst$' | sort -V | tail -1)
[ -n "$TMPL" ] || die "hittade ingen Debian 12-mall"
pveam list "$TSTORE" | grep -q "$TMPL" || pveam download "$TSTORE" "$TMPL"

say "Skapar container $CTID"
pct create "$CTID" "$TSTORE:vztmpl/$TMPL" --hostname "$HOSTNAME" --cores 1 --memory 512 --swap 256 \
  --rootfs "$STORAGE:4" --net0 "name=eth0,bridge=$BRIDGE,ip=dhcp" --unprivileged 1 --features nesting=1 --onboot 1 \
  --description "Zappio hemma – https för IPTV-video i bilen. Inställningar: zappio-home status"
# Tailscale needs the tun device inside the container
cat >> "/etc/pve/lxc/$CTID.conf" <<EOF
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
EOF
pct start "$CTID"
for i in $(seq 1 30); do pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 && break; sleep 2; done

say "Installerar Node.js och Tailscale"
pct exec "$CTID" -- env LANG=C.UTF-8 LC_ALL=C.UTF-8 bash -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq nodejs curl ca-certificates >/dev/null && curl -fsSL https://tailscale.com/install.sh | sh >/dev/null'

say "Installerar Zappio hemma"
pct exec "$CTID" -- bash -c 'useradd -r -s /usr/sbin/nologin -d /var/lib/zappio-home zappio 2>/dev/null || true; mkdir -p /opt/zappio-home /var/lib/zappio-home; chown zappio:zappio /var/lib/zappio-home; chmod 700 /var/lib/zappio-home'
pct push "$CTID" "$tmp/server.mjs" /opt/zappio-home/server.mjs --perms 644
pct push "$CTID" "$tmp/admin.html" /opt/zappio-home/admin.html --perms 644
pct push "$CTID" "$tmp/zappio-home" /usr/local/bin/zappio-home --perms 755
pct push "$CTID" "$tmp/zappio-home.service" /etc/systemd/system/zappio-home.service --perms 644
pct exec "$CTID" -- bash -c 'systemctl daemon-reload && systemctl enable --now zappio-home >/dev/null 2>&1 && sleep 1 && systemctl is-active zappio-home >/dev/null' || die "tjänsten startade inte – se: pct exec $CTID -- journalctl -u zappio-home"

say "Tailscale och Funnel"
# Full path and bash: pct exec does not always search /usr/local/bin
pct exec "$CTID" -- env LANG=C.UTF-8 bash /usr/local/bin/zappio-home setup </dev/tty || {
  echo "Tailscale blev inte klart. Kör senare:  pct exec $CTID -- bash /usr/local/bin/zappio-home setup"
}
echo
echo "Container $CTID är klar. Kommandon:  pct exec $CTID -- bash /usr/local/bin/zappio-home status | link | update"
