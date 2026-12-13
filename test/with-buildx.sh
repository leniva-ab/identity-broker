#!/usr/bin/env bash
# Runs a command with the mise-pinned docker buildx available as a Docker CLI plugin, in
# $DOCKER_CONFIG (a temporary one when unset), so the user's ~/.docker is never touched.
# The Dockerfile needs BuildKit ($BUILDPLATFORM); the classic builder cannot parse it.
set -euo pipefail

plugin=""
if command -v mise >/dev/null; then
  dir="$(mise where aqua:docker/buildx 2>/dev/null || true)"
  [ -n "$dir" ] && plugin="$dir/docker-cli-plugin-docker-buildx"
fi

if [ -n "$plugin" ] && [ -x "$plugin" ]; then
  if [ -z "${DOCKER_CONFIG:-}" ]; then
    DOCKER_CONFIG="$(mktemp -d)"
    trap 'rm -r "$DOCKER_CONFIG"' EXIT
    export DOCKER_CONFIG
  fi
  mkdir -p "$DOCKER_CONFIG/cli-plugins"
  ln -sf "$plugin" "$DOCKER_CONFIG/cli-plugins/docker-buildx"
fi

export DOCKER_BUILDKIT=1
"$@"
