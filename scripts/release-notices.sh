#!/bin/sh
# Write THIRD-PARTY-NOTICES.txt and glibc-source.tar for the agent in the
# tested image, from the packages and toolchain that built it.
set -eu
[ $# = 1 ] || { echo "Usage: release-notices.sh OUTPUT_DIRECTORY" >&2; exit 2; }
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$1"
out=$(CDPATH= cd -- "$1" && pwd)
docker run --rm -i -v "$repo/LICENSE:/license:ro" -v "$out:/out" x11-bridge-blood-test sh -eu <<'IMAGE'
glibc=$(dpkg-query -W -f '${source:Version}' libc6-dev)
gcc=$(dpkg-query -W -f '${source:Version}' libgcc-12-dev)
section() {
    printf '\n\n======== %s ========\n\n' "$1"
    cat "$2"
}
{
    cat <<TEXT
x11-bridge-agent is a static binary. It contains:

- x11-bridge, under the MIT License
- the Blood runtime and standard library, under the MIT License, with
  third-party parts listed below, including Unicode data under the
  Unicode License V3
- the GNU C Library, Debian package glibc $glibc, under the GNU Lesser
  General Public License 2.1 or later and the other licenses listed below
- startup and support code from GCC, Debian package gcc-12 $gcc, under the
  GNU General Public License 3 with the GCC Runtime Library Exception

glibc-source.tar in the same release holds the source of that glibc package.
To use a changed glibc, build the agent from the x11-bridge source at the
release's tag, as scripts/Dockerfile.blood does, with that glibc installed.
TEXT
    section 'x11-bridge: MIT License' /license
    section 'Blood: MIT License' /opt/blood/LICENSE
    section 'Blood: third-party notices' /opt/blood/THIRD-PARTY-NOTICES.md
    section 'Unicode License V3' /opt/blood/UNICODE-LICENSE.txt
    section 'GNU C Library: copyright and licenses' /usr/share/doc/libc6-dev/copyright
    section 'GNU Lesser General Public License 2.1' /usr/share/common-licenses/LGPL-2.1
    section 'GCC: copyright and Runtime Library Exception' "$(readlink -f /usr/share/doc/libgcc-12-dev)/copyright"
    section 'GNU General Public License 3' /usr/share/common-licenses/GPL-3
} > /out/THIRD-PARTY-NOTICES.txt

sed -i 's/^Types: deb$/Types: deb-src/' /etc/apt/sources.list.d/debian.sources
apt-get update -qq
mkdir /tmp/source
cd /tmp/source
apt-get source -qq --download-only "glibc=$glibc"
ls glibc_*.dsc glibc_*.orig.tar.* glibc_*.debian.tar.* > /dev/null
tar --sort=name --owner=0 --group=0 --numeric-owner -cf /out/glibc-source.tar glibc_*
chmod 0644 /out/THIRD-PARTY-NOTICES.txt /out/glibc-source.tar
IMAGE
