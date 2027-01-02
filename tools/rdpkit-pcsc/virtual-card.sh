#!/usr/bin/env bash
# Runs the card tests of rdpkit-pcsc against pcsc-lite, the vpcd virtual reader and
# fakecard, in containers with no network. Needs the local images `rust:latest` and `fakecard:latest` (built from
# ../fakecard; both Debian trixie) and downloads nothing.
#
#   tools/rdpkit-pcsc/virtual-card.sh [test filter]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# The directory that holds the rdpkit checkout and, beside it, pcsckit: what the path dependency sees.
rdpkit=$(cd "$here/../.." && pwd)
beside=$(dirname "$rdpkit")
name=$(basename "$rdpkit")
work=rdpkit-pcsc-test-$$
# Git Bash on Windows would rewrite the container paths.
export MSYS_NO_PATHCONV=1
host() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

docker volume create "$work" >/dev/null
trap 'docker volume rm -f "$work" >/dev/null' EXIT

# The library to link against is taken from the image that has the service.
docker run --rm --network none -v "$work:/work" --entrypoint sh fakecard:latest -c \
    'mkdir -p /work/lib && cp -L /usr/lib/x86_64-linux-gnu/libpcsclite.so.1 /work/lib/ &&
     ln -s libpcsclite.so.1 /work/lib/libpcsclite.so'

docker run --rm --network none -v "$(host "$beside"):/src:ro" -v "$work:/work" \
    -e RUSTFLAGS="-L /work/lib" -e CARGO_TARGET_DIR=/work/target rust:latest sh -ec '
    mkdir -p /work/bin
    build() {
        manifest=$1
        shift
        cargo test --offline --manifest-path "$manifest" --no-run "$@" 2>&1 | tee /work/build.log
        sed -n "s/.*Executable tests\/\([a-z_]*\)\.rs (\(.*\))/\1 \2/p" /work/build.log |
            while read -r test path; do cp "$path" "/work/bin/$test"; done
    }
    # Each workspace is copied out so that its lock file can be written.
    mkdir -p /work/copy
    cp -r /src/pcsckit /work/copy/
    mkdir -p /work/copy/'"$name"'/tools
    cp -r /src/'"$name"'/Cargo.toml /src/'"$name"'/src /src/'"$name"'/testsupport /work/copy/'"$name"'/
    cp -r /src/'"$name"'/tools/rdpkit-pcsc /work/copy/'"$name"'/tools/
    rm -rf /work/copy/pcsckit/target /work/copy/'"$name"'/tools/rdpkit-pcsc/target
    build /work/copy/'"$name"'/tools/rdpkit-pcsc/Cargo.toml --test virtual_card
'

docker run --rm --network none -v "$work:/work" -e FILTER="${1:-}" --entrypoint bash fakecard:latest -c '
    pcscd --foreground --disable-polkit >/tmp/pcscd.log 2>&1 &
    sleep 1
    # The tests take the card out and put it back with these.
    export PCSC_TEST_INSERT_CARD="fakecard >>/tmp/card.log 2>&1 & echo \$! >/tmp/card.pid
        for _ in \$(seq 100); do opensc-tool -a >/dev/null 2>&1 && exit 0; sleep 0.2; done; exit 1"
    export PCSC_TEST_REMOVE_CARD="kill \$(cat /tmp/card.pid)
        for _ in \$(seq 100); do opensc-tool -a >/dev/null 2>&1 || exit 0; sleep 0.2; done; exit 1"
    sh -c "$PCSC_TEST_INSERT_CARD"
    timeout 120 /work/bin/virtual_card --ignored --test-threads=1 $FILTER
'
