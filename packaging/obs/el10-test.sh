#!/usr/bin/env bash
# Checks OBS's AlmaLinux 10 package on Enterprise Linux 10's own kernel and SELinux, in a
# virtual machine (design/OBS.md; obs-watch.yml's el10 job, an x86-64 runner with KVM):
#
#   packaging/obs/el10-test.sh VERSION
#
# Boots AlmaLinux 10's GenericCloud image (its checksum checked against AlmaLinux's signed
# CHECKSUM), installs cantainer VERSION from the OBS repository AlmaLinux_10 as the install
# page says, then, as an ordinary user, with SELinux enforcing:
#   - `cant check` must report Landlock and seccomp working on this kernel;
#   - a cant reads the file it's given, and is refused /etc/shadow and ~/.ssh;
#   - SELinux logs no denial (AVC) for cant;
# and removes the package. A container can't show this: it runs on the runner's kernel.
set -euo pipefail
V=${1:?usage: packaging/obs/el10-test.sh VERSION}
work=${RUNNER_TEMP:-$(mktemp -d)}/el10
mkdir -p "$work" && cd "$work"
images=https://repo.almalinux.org/almalinux/10/cloud/x86_64/images

# The image, checked: the newest GenericCloud image AlmaLinux's CHECKSUM lists (signed by
# AlmaLinux's release key), by its sha256 there.
curl -fsSLO "$images/CHECKSUM" -fsSLO "$images/CHECKSUM.asc"
curl -fsSL https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-10 | gpg --batch --quiet --import
gpg --batch --quiet --verify CHECKSUM.asc CHECKSUM
image=$(grep -oE 'AlmaLinux-10-GenericCloud-10\.[0-9]+-[0-9]+\.[0-9]+\.x86_64\.qcow2$' CHECKSUM | sort -V | tail -n 1)
[ -n "$image" ] || { echo "el10-test: no GenericCloud image in CHECKSUM" >&2; exit 1; }
curl -fsSLO "$images/$image"
grep -E "  $image\$" CHECKSUM | sha256sum --check

# A user and a key for this run only, through cloud-init.
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: [$(cat key.pub)]
EOF
printf 'instance-id: el10\nlocal-hostname: el10\n' > meta-data
cloud-localds seed.iso user-data meta-data
qemu-img create -q -f qcow2 -F qcow2 -b "$image" disk.qcow2 20G
qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 2 -nographic \
  -drive file=disk.qcow2,if=virtio -drive file=seed.iso,if=virtio,media=cdrom \
  -nic user,model=virtio,hostfwd=tcp:127.0.0.1:2222-:22 > console.log 2>&1 &
vm=$!
trap 'kill $vm 2>/dev/null || true' EXIT
ssh_vm() { ssh -q -i key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 tester@127.0.0.1 "$@"; }
for i in $(seq 1 60); do ssh_vm true 2>/dev/null && break; [ "$i" = 60 ] && { tail -50 console.log; exit 1; }; sleep 5; done

ssh_vm "V=$V" 'bash -s' <<'GUEST'
set -euo pipefail
echo "kernel $(uname -r), SELinux $(getenforce)"
test "$(getenforce)" = Enforcing
sudo dnf -y -q install dnf-plugins-core
sudo dnf config-manager --add-repo https://download.opensuse.org/repositories/home:/arieradle:/cantainer/AlmaLinux_10/home:arieradle:cantainer.repo
for i in $(seq 1 60); do sudo dnf -q --refresh list --available cantainer 2>/dev/null | grep -q " $V-" && break; [ "$i" = 60 ] && exit 1; sleep 60; done
sudo dnf -y install cantainer
test "$(cant --version)" = "cant $V"
# cant check's verdict: Landlock ABI >= 3 and seccomp on this architecture (it exits 1 if not).
cant check | tee check.txt
grep -q '^landlock: ABI' check.txt || { echo "Landlock isn't working on this kernel" >&2; exit 1; }
grep -q '^seccomp:  supported on ' check.txt || { echo "seccomp isn't working on this kernel" >&2; exit 1; }
start=$(date '+%m/%d/%Y %H:%M:%S')
mkdir -p ~/.ssh work && echo secret > ~/.ssh/id_test && cd work && echo hello > notes.txt
test "$(cant run cat notes.txt)" = hello
if cant run cat /etc/shadow 2>/dev/null; then echo "a cant read /etc/shadow" >&2; exit 1; fi
if cant run cat ~/.ssh/id_test 2>/dev/null; then echo "a cant read ~/.ssh" >&2; exit 1; fi
# SELinux: no denial for cant or the programs it ran.
if sudo ausearch -m AVC,USER_AVC -ts "$start" 2>/dev/null | grep -E 'comm="(cant|canx|cat)"'; then
  echo "SELinux denied something to cant" >&2; exit 1
fi
sudo dnf -y remove cantainer
if command -v cant >/dev/null; then echo "cant is still installed" >&2; exit 1; fi
echo "EL10: cantainer $V installed, Landlock and seccomp enforced under SELinux enforcing, removed"
GUEST
