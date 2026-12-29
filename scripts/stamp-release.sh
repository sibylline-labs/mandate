#!/usr/bin/env bash
# Stamps a package directory for publish: sets `version` and, when the package peers on
# the core package, sets that peer to ^<version> so it includes the core released with it.
# A workspace range must match the workspace core version, or the install resolves from the registry.
set -euo pipefail

usage="usage: stamp-release.sh <package-dir> <version>"
dir="${1:?$usage}"
version="${2:?$usage}"
core_peer="peerDependencies.@sibylline-labs/mandate"

cd "$dir"
[[ -f package.json ]] || { echo "stamp-release: no package.json in $dir" >&2; exit 1; } # npm would stamp the parent
npm pkg set "version=$version" --ignore-scripts
range="$(npm pkg get "$core_peer" --ignore-scripts)"
if [[ "$range" != "{}" ]]; then
  npm pkg set "$core_peer=^$version" --ignore-scripts
fi
