#!/usr/bin/env bash
# Builds OpenABE at a fixed commit into $ZROOT (default /openabe).
# Used by docker/Dockerfile; can also be run on an Ubuntu 24.04 host.
set -euo pipefail
OPENABE_COMMIT="${OPENABE_COMMIT:-b8f9d3c8a2620c1185ca972248f7af39c1eae68c}"
# RELIC 0.5.0 (pinned by OpenABE) does not compile with GCC >= 11
# ("size of array element is not a multiple of its alignment" in blake2.h),
# so the toolchain is switched to GCC 9, the default of the Ubuntu 20.04 era.
GCC_VERSION="${OPENABE_GCC_VERSION:-9}"
ZROOT="${ZROOT:-/openabe}"
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

$SUDO apt-get update
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates git wget unzip autoconf m4 libtool g++ make cmake \
    libgmp-dev libssl-dev bison flex libfl-dev libglib2.0-dev python3 lsb-release \
    "gcc-$GCC_VERSION" "g++-$GCC_VERSION"
# /usr/local/bin comes before /usr/bin in PATH, so these links select GCC 9
for t in gcc:gcc g++:g++ cc:gcc c++:g++; do
    $SUDO ln -sf "/usr/bin/${t##*:}-$GCC_VERSION" "/usr/local/bin/${t%%:*}"
done
hash -r
g++ --version | head -1

if [ ! -d "$ZROOT/.git" ]; then
    git clone https://github.com/zeutro/openabe.git "$ZROOT"
fi
cd "$ZROOT"
git checkout -q "$OPENABE_COMMIT"
mkdir -p bin && ln -sf "$(command -v bison)" bin/bison   # as deps/install_pkgs.sh does
# shellcheck disable=SC1091
set +u; . ./env; set -u
# deps in parallel; src/, cli/ and examples/ in order (their makefiles race under -j)
make -j"$(nproc)" deps
make src    # sequential: bison must generate zparser.tab.hh before zscanner.o
make cli
make examples
echo "[openabe] built $(git rev-parse HEAD) in $ZROOT"
