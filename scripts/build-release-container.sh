#!/usr/bin/env bash
# Build the release binary (docs/releasing.md step 3) in the Ubuntu 24.04 image of
# contrib/release-builder, so the binary needs glibc 2.39 on any build host with Docker.
#
#   scripts/build-release-container.sh --lib-dir DIR [--out DIR]
#
# DIR holds libzvec_c_api.so (ZVEC_LIB_DIR). The checkout is mounted read-only at /dm-lite and
# must be clean. The target directory is fresh (default: a new /var/tmp/dmem-build.XXXXXX);
# the binary is <out>/release/dmem. Nothing is cached between builds: every release build downloads its
# crates fresh (--locked checks each .crate against Cargo.lock), so no earlier build can have prepared it.
#
# CARGO_BUILD_JOBS, when set, reaches the build inside the container and also caps the
# container at that many CPUs (docker run --cpus). The container's processes are children of
# dockerd, not of this shell, so `nice` on this script does not reach them; the cap does. The
# job count does not change the binary's bytes.
set -euo pipefail

lib_dir= out=
while [ $# -gt 0 ]; do
    case "$1" in
        --lib-dir) lib_dir=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "usage: $0 --lib-dir DIR [--out DIR]" >&2; exit 2 ;;
    esac
done
[ -n "$lib_dir" ] && [ -f "$lib_dir/libzvec_c_api.so" ] || { echo "build-release: --lib-dir must hold libzvec_c_api.so" >&2; exit 2; }
lib_dir=$(cd "$lib_dir" && pwd)

root=$(git rev-parse --show-toplevel)    # the checkout to build: the current directory's
[ -z "$(git -C "$root" status --porcelain --untracked-files=all)" ] || { echo "build-release: the tree is not clean" >&2; exit 1; }
# a cargo config, cargo home/cache or toolchain file in the checkout, tracked or not, in any letter case and at
# any depth (even one a global ignore hides), would change the build (rule 2)
guard_re='(^|/)(\.cargo(-home|-cache)?|rust-toolchain(\.toml)?|\.deny\.toml)(/|$)'
tmpd=$(mktemp -d) || exit 1
trap 'rm -rf "$tmpd"' EXIT
# NUL-separated, then split on newlines: names reach grep raw, never C-quoted
git -C "$root" ls-files -z > "$tmpd/ls" || exit 1
files=$(tr '\0' '\n' < "$tmpd/ls") || exit 1
hits=$(printf '%s\n' "$files" | grep -Ei "$guard_re" || [ $? -eq 1 ]) || exit 1
[ -z "$hits" ] || { echo "build-release: tracked cargo config/toolchain paths:" >&2; printf '%s\n' "$hits" >&2; exit 1; }
# a tracked symlink (mode 120000) can point outside the checkout, so none is built (same as the CI guard)
git -C "$root" ls-files -s -z > "$tmpd/lss" || exit 1
entries=$(tr '\0' '\n' < "$tmpd/lss") || exit 1
links=$(printf '%s\n' "$entries" | grep -E '^120000 ' || [ $? -eq 1 ]) || { echo "build-release: symlink scan failed" >&2; exit 1; }
[ -z "$links" ] || { echo "build-release: tracked symlink(s): $(printf '%s\n' "$links" | cut -f2- | tr '\n' ' ')" >&2; exit 1; }
disk=$(cd "$root" && find . -path ./.git -prune -o -print) || exit 1
hits=$(printf '%s\n' "$disk" | grep -Ei "$guard_re" || [ $? -eq 1 ]) || exit 1
[ -z "$hits" ] || { echo "build-release: cargo config/toolchain paths on disk:" >&2; printf '%s\n' "$hits" >&2; exit 1; }

if [ -z "$out" ]; then
    out=$(mktemp -d /var/tmp/dmem-build.XXXXXX)
else
    mkdir -p "$out"
    [ -z "$(ls -A "$out")" ] || { echo "build-release: $out is not empty" >&2; exit 1; }
fi
out=$(cd "$out" && pwd)

limit=()
if [ -n "${CARGO_BUILD_JOBS:-}" ]; then
    [[ $CARGO_BUILD_JOBS =~ ^[1-9][0-9]{0,2}$ ]] || { echo "build-release: CARGO_BUILD_JOBS must be a whole number from 1 to 999" >&2; exit 2; }
    limit=(-e "CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS" --cpus "$CARGO_BUILD_JOBS")
fi

# The image comes from the script's own checkout, so an older tag (without the Dockerfile) can be built.
ctx=$(cd "$(dirname "$0")/../contrib/release-builder" && pwd)
# the toolchain the image installed as its default; RUSTUP_TOOLCHAIN only names it, so the binary is unchanged
rust_version=$(sed -n 's/^ARG RUST_VERSION=\([0-9][0-9.]*\)$/\1/p' "$ctx/Dockerfile")
[[ $rust_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "build-release: no ARG RUST_VERSION= in $ctx/Dockerfile" >&2; exit 1; }
image=dm-lite-release-builder:$(sha256sum < "$ctx/Dockerfile" | cut -c1-12)-$(id -u)
if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build -q -t "$image" --build-arg UID="$(id -u)" --build-arg GID="$(id -g)" "$ctx" >/dev/null
fi

echo "build-release: image id $(docker image inspect -f '{{.Id}}' "$image")"
# BUILD records what was built: the commit and the library, taken before the build starts
commit=$(git -C "$root" rev-parse HEAD)
lib_sha=$(sha256sum "$lib_dir/libzvec_c_api.so" | cut -c1-64)
echo "build-release: $commit in $image -> $out${CARGO_BUILD_JOBS:+ (jobs and CPUs: $CARGO_BUILD_JOBS)}"
docker run --rm "${limit[@]}" -e RUSTUP_TOOLCHAIN="$rust_version" \
    -v "$root:/dm-lite:ro" -v "$lib_dir:/zvec:ro" -v "$out:/target" \
    "$image" bash -c '
        set -euo pipefail
        export CARGO_TARGET_DIR=/target ZVEC_LIB_DIR=/zvec ZVEC_AUTO_BUILD=0 CARGO_INCREMENTAL=0
        export CFLAGS="-ffile-prefix-map=$PWD=/dm-lite -ffile-prefix-map=$CARGO_HOME=/cargo"
        export CXXFLAGS="$CFLAGS"
        export RUSTFLAGS="--remap-path-prefix=$PWD=/dm-lite --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rust-sysroot"
        v=$(rustc -V); echo "$v"
        case "$v" in "rustc $RUSTUP_TOOLCHAIN "*) ;; *) echo "build-release: wrong toolchain: $v (want $RUSTUP_TOOLCHAIN)" >&2; exit 1 ;; esac
        gcc --version | sed -n 1p; ldd --version | sed -n 1p; echo "jobs: ${CARGO_BUILD_JOBS:-all CPUs}"
        cargo build --release --locked --features dist
    '
# package-release.sh checks the binary against this: the commit built, the lib it linked and the binary
bin_sha=$(sha256sum "$out/release/dmem" | cut -c1-64)
printf 'commit %s\nlib %s\nbin %s\n' "$commit" "$lib_sha" "$bin_sha" > "$out/BUILD"
echo "build-release: $out/release/dmem sha256 $bin_sha"
