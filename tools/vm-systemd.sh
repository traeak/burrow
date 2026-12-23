#!/bin/bash
# Runs tools/systemd-checks.sh in a virtual machine, with the store a file
# and again on a disk of its own (a raw block device): Debian 13's cloud
# image, fetched once, checked against Debian's checksums and kept in DIR;
# each run is on a new disk over it. Not one of check-all.sh's: it needs
# qemu with KVM, 4 GB of memory and, the first time, the network.
#
# usage: tools/vm-systemd.sh [uring|threaded ...]   (after `zig build`;
# default both. BURROW=path picks another binary, whose CPU features this
# machine must have; DIR, default ~/.cache/burrow-vm; KEEP=1 leaves it
# running.)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
burrow=${BURROW:-$here/../zig-out/bin/burrow}
DIR=${DIR:-$HOME/.cache/burrow-vm}
[ -x "$burrow" ] || { echo "build burrow first (zig build)" >&2; exit 1; }
[ 0 -lt $# ] || set -- uring threaded
image=debian-13-genericcloud-amd64.qcow2
url=https://cloud.debian.org/images/cloud/trixie/latest
mkdir -p "$DIR"
if [ ! -f "$DIR/$image" ]; then
  curl -sSfL -o "$DIR/$image.part" "$url/$image"
  want=$(curl -sSfL "$url/SHA512SUMS" | awk -v f=$image '$2 == f { print $1 }')
  [ -n "$want" ] && [ "$want" = "$(sha512sum "$DIR/$image.part" | cut -d' ' -f1)" ] || { echo "$image: checksum differs" >&2; exit 1; }
  mv "$DIR/$image.part" "$DIR/$image"
fi

T=$(mktemp -d "$DIR/run.XXXXXX")
seed_pid=
cleanup() {
  if [ -n "${KEEP:-}" ]; then echo "kept: ssh -i $T/key -p $ssh_port root@127.0.0.1; $T"; return; fi
  if [ -f "$T/qemu.pid" ]; then kill "$(cat "$T/qemu.pid")" 2> /dev/null || true; fi
  if [ -n "$seed_pid" ]; then kill "$seed_pid" 2> /dev/null || true; fi
  rm -rf "${T:?}"
}
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
ssh_port=$(free_port) seed_port=$(free_port)
trap cleanup EXIT
ssh-keygen -q -t ed25519 -N '' -C burrow-vm -f "$T/key"
mkdir "$T/seed"
printf 'instance-id: burrow\nlocal-hostname: burrow\n' > "$T/seed/meta-data"
: > "$T/seed/vendor-data"
printf '#cloud-config\ndisable_root: false\nusers:\n  - name: root\n    ssh_authorized_keys:\n      - %s\n' "$(cat "$T/key.pub")" > "$T/seed/user-data"
python3 -I -m http.server "$seed_port" --bind 127.0.0.1 --directory "$T/seed" > /dev/null 2>&1 &
seed_pid=$!
qemu-img create -q -f qcow2 -b "$DIR/$image" -F qcow2 "$T/disk.qcow2" 12G
truncate -s 2G "$T/store.raw"
qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4096 -display none -serial "file:$T/console.log" \
  -drive "file=$T/disk.qcow2,if=none,id=system" -device virtio-blk-pci,drive=system,bootindex=1 \
  -drive "file=$T/store.raw,if=none,id=store,format=raw" -device virtio-blk-pci,drive=store,serial=burrow-store -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
  -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:$seed_port/" -pidfile "$T/qemu.pid" -daemonize
opts=(-i "$T/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3)
vm() { ssh "${opts[@]}" -p "$ssh_port" root@127.0.0.1 "$@"; }
up() { # BOOT-ID: until it answers, from another boot than that
  for _ in $(seq 90); do
    id=$(vm cat /proc/sys/kernel/random/boot_id 2> /dev/null) && [ "$id" != "$1" ] && return 0
    sleep 1
  done
  echo "the machine did not come up:" >&2; tail -20 "$T/console.log" >&2; exit 1
}
up none
vm 'cloud-init status --wait > /dev/null; systemctl is-system-running --wait; systemctl --version | head -1; uname -r' || true
tar c -C "$here/.." conf/systemd tools/systemd-checks.sh tools/restart-load.py tools/bench-origin.py | vm 'mkdir -p /opt/checks && tar x -C /opt/checks'
scp "${opts[@]}" -P "$ssh_port" "$burrow" root@127.0.0.1:/opt/checks/burrow
bad=0
for run in "${@/%/ }" "${@/%/ /dev/disk/by-id/virtio-burrow-store}"; do
  echo "== $run"
  # Unquoted there: the backend, and the device if any.
  vm "/opt/checks/tools/systemd-checks.sh /opt/checks $run" || bad=1
  boot=$(vm cat /proc/sys/kernel/random/boot_id)
  vm systemctl reboot 2> /dev/null || true
  up "$boot"
  vm /opt/checks/tools/systemd-checks.sh /opt/checks rebooted || bad=1
done
exit $bad
