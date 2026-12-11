#!/bin/sh
# Builds one Linux package inside a throwaway container of the distribution, as
# root, from the repository it sits in. The package lands in dist/.
#   build.sh arch|ubuntu|fedora|opensuse
set -eu
distro=$1
cd "$(dirname "$0")/.."
tree=$(pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
mkdir -p dist

rust() {
  curl -sSfL https://sh.rustup.rs | sh -s -- -y --profile minimal
  . "$HOME/.cargo/env"
  cargo build --release --locked
}

case $distro in
  arch)
    pacman -Syu --noconfirm --needed base-devel cargo pkgconf openssl
    # makepkg refuses to run as root, and builds in the tree it sits in.
    useradd -m builder
    cp -a "$tree" /tmp/tree
    chown -R builder /tmp/tree
    su builder -c 'cd /tmp/tree/packaging/arch && makepkg --nodeps'
    cp /tmp/tree/packaging/arch/*.pkg.tar.zst dist/
    ;;
  ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev pkg-config libssl-dev
    rust
    root=$(mktemp -d)
    chmod 755 "$root"
    sh packaging/linux/install.sh "$root" target/release/network-toolbox
    install -Dm644 LICENSE "$root/usr/share/doc/network-toolbox/copyright"
    install -d "$root/DEBIAN"
    sed -e "s/@VERSION@/$version/" -e "s/@SIZE@/$(du -sk "$root/usr" | cut -f1)/" \
      packaging/debian/control > "$root/DEBIAN/control"
    install -m755 packaging/debian/postinst "$root/DEBIAN/postinst"
    dpkg-deb --root-owner-group --build "$root" "dist/network-toolbox_${version}_amd64.deb"
    ;;
  fedora | opensuse)
    if [ "$distro" = fedora ]; then
      dnf install -y curl gcc pkgconf-pkg-config openssl-devel rpm-build
    else
      zypper --non-interactive refresh
      zypper --non-interactive install curl gcc pkg-config libopenssl-devel rpm-build
    fi
    rust
    out=$(mktemp -d)
    rpmbuild -bb --define "_topdir $out" --define "version $version" --define "tree $tree" \
      packaging/rpm/network-toolbox.spec
    cp "$out"/RPMS/x86_64/*.rpm "dist/network-toolbox-$version-1.$distro.x86_64.rpm"
    ;;
  *)
    echo "unknown distribution: $distro" >&2
    exit 2
    ;;
esac
ls -l dist
