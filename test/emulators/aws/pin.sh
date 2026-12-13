#!/usr/bin/env bash
# Downloads the current aws-emulator LTS/latest RPMs for both architectures, prints the packaged
# version and rewrites the SHA_ARM64/SHA_AMD64 pins in the Dockerfile next to this script.
set -eu -o pipefail

dir=$(cd "$(dirname "$0")" && pwd)
docker=${DOCKER:-docker}
base=https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

for arch in aarch64 x86_64; do
  curl -fsSL -o "$tmp/$arch.rpm" "$base/aws-emulator-$arch.rpm"
done
arm=$(sha "$tmp/aarch64.rpm")
amd=$(sha "$tmp/x86_64.rpm")

image=$(sed -n 's/^FROM \(.*amazonlinux.*\)$/\1/p' "$dir/Dockerfile")
# The RPM goes in on stdin: bind mounts of a host temp dir are not shared by every container VM.
if version=$("$docker" run --rm -i --entrypoint sh "$image" -c 'cat >/e.rpm && rpm -qp --qf "%{VERSION}-%{RELEASE}" /e.rpm' <"$tmp/x86_64.rpm" 2>/dev/null); then
  echo "aws-emulator version: $version"
else
  echo "aws-emulator version: unknown (rpm query failed)"
fi

sed -i.bak -e "s/^ARG SHA_ARM64=.*/ARG SHA_ARM64=$arm/" -e "s/^ARG SHA_AMD64=.*/ARG SHA_AMD64=$amd/" "$dir/Dockerfile"
rm -f "$dir/Dockerfile.bak"
echo "SHA_ARM64=$arm"
echo "SHA_AMD64=$amd"
