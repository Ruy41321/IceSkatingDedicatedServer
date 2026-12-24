#!/bin/bash
# Builds the dedicated game server from the sources of the game into docker/game_server/build/, which is not in git.
# Needed before "make dev-up" and before a deploy (deploy.sh runs it). Git Bash on the development PC.
#   ./build_server.sh [game checkout]      default: ../IceSkating
# Needs Godot 4.5.1 with its export templates, and the real LFS files in the checkout ("git lfs checkout").
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
game="$(cd "${1:-$here/../IceSkating}" && pwd)"
godot="${GODOT:-/c/Program Files/Godot_v4.5.1/Godot_v4.5.1-stable_win64_console.exe}"
out="$here/docker/game_server/build"

# The editor rewrites .import and .uid files on its own: they do not count
changes="$(git -C "$game" status --porcelain -- srcs | grep -vE '\.(import|uid)$' || true)"
if [ -n "$changes" ]; then
  echo "The game has changes that are not committed: commit them, or build another checkout." >&2
  echo "$changes" >&2
  exit 1
fi

commit="$(git -C "$game" rev-parse --short HEAD)"
echo "Building the game server from $game ($commit) ..."
mkdir -p "$out"
rm -f "$out/IceSkating.x86_64" "$out/VERSION"  # An old build must never pass for a new one
if ! "$godot" --headless --path "$(cygpath -m "$game/srcs")" --import > "$out/export.log" 2>&1 ||
   ! "$godot" --headless --path "$(cygpath -m "$game/srcs")" --export-release "Linux" "$(cygpath -m "$out/IceSkating.x86_64")" >> "$out/export.log" 2>&1 ||
   [ ! -s "$out/IceSkating.x86_64" ]; then
  echo "Export failed, see $out/export.log" >&2
  exit 1
fi
echo "$commit" > "$out/VERSION"
echo "Built: $(du -h "$out/IceSkating.x86_64" | cut -f1), game $commit"
