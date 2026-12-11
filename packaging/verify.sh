#!/bin/sh
# Installs a package in a clean container, as root, and starts the tool on a
# virtual screen. Fails if a library is missing or the tool does not stay up.
#   verify.sh <package file>
set -eu
package=$(realpath "$1")

case $package in
  *.pkg.tar.zst)
    pacman -Syu --noconfirm
    pacman -U --noconfirm "$package"
    ;;
  *.deb)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends "$package"
    ;;
  *.rpm)
    if command -v dnf > /dev/null; then
      dnf install -y --setopt=install_weak_deps=False "$package"
    else
      zypper --non-interactive refresh
      zypper --non-interactive install --allow-unsigned-rpm --no-recommends "$package"
    fi
    ;;
esac

# Checked before the virtual screen is installed, which would bring libraries of its own.
cached=$(ldconfig -p)
# libpcap is .so.0.8 on Debian and Ubuntu; the tool tries both names.
echo "$cached" | grep -qE 'libpcap\.so\.(1|0\.8) ' || { echo "missing: libpcap" >&2; exit 1; }
for library in libvulkan.so.1 libEGL.so.1 libfontconfig.so.1 libdbus-1.so.3 \
  libwayland-client.so.0 libwayland-egl.so.1 libxkbcommon.so.0 libxkbcommon-x11.so.0 \
  libX11.so.6 libX11-xcb.so.1 libXcursor.so.1 libXi.so.6; do
  echo "$cached" | grep -qF "$library" || { echo "missing: $library" >&2; exit 1; }
done
if ldd /usr/bin/network-toolbox | grep -F "not found"; then exit 1; fi

# A virtual screen and a software renderer, for the test only.
if command -v pacman > /dev/null; then
  pacman -S --noconfirm xorg-server-xvfb vulkan-swrast
elif command -v apt-get > /dev/null; then
  apt-get install -y --no-install-recommends xvfb xauth mesa-vulkan-drivers
elif command -v dnf > /dev/null; then
  dnf install -y xorg-x11-server-Xvfb mesa-vulkan-drivers
else
  zypper --non-interactive install xorg-x11-server-Xvfb libvulkan_lvp
fi

Xvfb :99 -screen 0 1280x800x24 > /tmp/xvfb.log 2>&1 &
sleep 3
export DISPLAY=:99
status=0
timeout 20 network-toolbox --mock > /tmp/app.log 2>&1 || status=$?
cat /tmp/app.log
# 124: still running when the time was up.
if [ "$status" != 124 ]; then
  echo "the tool exited with status $status" >&2
  exit 1
fi
echo "OK: $(basename "$package") installs and starts"
