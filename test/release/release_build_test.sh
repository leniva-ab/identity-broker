#!/usr/bin/env bash
# Asserts the release asset names the policy template downloads, the checksum file and the
# version stamped into the binary.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT

sums_check() {
  if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi
}

expect_names() {
  local version="$1" dir="$2" want got
  want="$(for t in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do echo "ibroker_${version}_${t}"; done; echo SHA256SUMS)"
  want="$(sort <<<"$want")"
  got="$(ls -1 "$dir" | sort)"
  if [ "$got" != "$want" ]; then
    echo "FAIL: unexpected files in $dir" >&2
    diff <(echo "$want") <(echo "$got") >&2 || true
    exit 1
  fi
}

# Same derivation as the policy template and release.yml: the tag has a v, the asset does not.
IBROKER_VERSION=v0.1.0-alpha.1
make -C "$root" release-build VERSION="${IBROKER_VERSION#v}" DIST="$tmp/tag" >/dev/null
expect_names 0.1.0-alpha.1 "$tmp/tag"
test -f "$tmp/tag/ibroker_0.1.0-alpha.1_linux_amd64"
echo "ok: IBROKER_VERSION=$IBROKER_VERSION -> ibroker_0.1.0-alpha.1_linux_amd64, no v, no .exe, no archive"

make -C "$root" release-build VERSION=0.0.0-test DIST="$tmp/dist" >/dev/null
expect_names 0.0.0-test "$tmp/dist"
(cd "$tmp/dist" && sums_check >/dev/null)
if grep -q '/' "$tmp/dist/SHA256SUMS"; then
  echo "FAIL: SHA256SUMS must list file names only" >&2
  exit 1
fi
echo "ok: names and checksums"

case "$(uname -s)" in Darwin) os=darwin ;; *) os=linux ;; esac
case "$(uname -m)" in arm64 | aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
got="$("$tmp/dist/ibroker_0.0.0-test_${os}_${arch}" version)"
if [ "$got" != "0.0.0-test" ]; then
  echo "FAIL: host binary printed '$got', want 0.0.0-test" >&2
  exit 1
fi
echo "ok: host binary prints 0.0.0-test"
