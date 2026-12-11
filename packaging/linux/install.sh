#!/bin/sh
# Installs the Linux files under a package root: install.sh <root> <binary>.
# The one list of files shared by the Arch, Debian and RPM packages.
set -eu
root=$1
binary=$2
src=$(cd "$(dirname "$0")/../.." && pwd)
share=$root/usr/share

install -Dm755 "$binary" "$root/usr/bin/network-toolbox"
install -Dm644 "$src/packaging/linux/network-toolbox.desktop" "$share/applications/network-toolbox.desktop"
for size in 48 64 128 256; do
  install -Dm644 "$src/packaging/linux/icons/$size.png" \
    "$share/icons/hicolor/${size}x$size/apps/network-toolbox.png"
done
install -Dm644 "$src/README.md" "$share/doc/network-toolbox/README.md"
install -Dm644 "$src/LICENSE" "$share/licenses/network-toolbox/LICENSE"
for notice in assets/fonts/OFL-PressStart2P.txt assets/fonts/OFL-VT323.txt assets/flags/LICENSE-circle-flags.md; do
  install -Dm644 "$src/$notice" "$share/licenses/network-toolbox/$(basename "$notice")"
done
