#!/usr/bin/env bash
# Install what the real-kernel build and guests need on an ubuntu-24.04 runner. CI keeps the
# downloaded packages in $RUNNER_TEMP/apt-archives between runs.
set -euo pipefail

archives="${RUNNER_TEMP:?}/apt-archives"
packages=(
  busybox-static clang cmake coreutils ethtool file iproute2 iptables jq kbd kmod nftables
  libbpf-dev libclang-dev libvirt-clients llvm pkg-config python3-argcomplete
  python3-requests python3-venv qemu-kvm rsync strace udev util-linux virtiofsd wireguard-tools zstd
)
mkdir -p "$archives/partial"
apt() { sudo apt-get -o Acquire::Retries=5 -o Dir::Cache::Archives="$archives" "$@"; }

echo 'debconf debconf/frontend select Noninteractive' | sudo debconf-set-selections
sudo grep -lE 'dl\.google\.com|packages\.microsoft\.com' /etc/apt/sources.list.d/* | xargs -r sudo rm -f || true
apt update
# A mirror connection can crawl for 20 minutes without failing. Drop it after three and
# reconnect; finished and partial files are kept. The install below has no limit.
for _ in 1 2 3; do
  if sudo timeout 180 apt-get -o Acquire::Retries=5 -o Dir::Cache::Archives="$archives" \
      install --yes --no-install-recommends --download-only "${packages[@]}"; then
    break
  fi
done
apt install --yes --no-install-recommends "${packages[@]}"
apt autoclean
# The cache step runs as the runner user.
sudo rm -rf "$archives/partial" "$archives/lock"
sudo chown -R "$(id -u):$(id -g)" "$archives"
