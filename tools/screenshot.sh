#!/bin/bash
# Takes one README screenshot of the app in demo mode.
# Usage: tools/screenshot.sh <name> [largest|smallest] [launch arguments…]
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# -lt 1 || $1 == *[[:space:]]* ]]; then
  echo "usage: tools/screenshot.sh <name> [largest|smallest] [launch arguments…]" >&2
  echo "Pass each argument separately; a name with spaces would save as a stray file in docs/." >&2
  exit 1
fi
name=$1; pick=${2:-largest}; shift; shift || true
pkill -x NASLab 2>/dev/null || true
sleep 0.5
open -n build/NASLab.app --args -demoData YES -ApplePersistenceIgnoreState YES -AppleLanguages '(en)' -zoomFactor 1 "$@"
sleep 3
id=$(swift tools/window-id.swift NASLab "$pick")
screencapture -o -x -l "$id" "docs/screenshot-$name.png"
pkill -x NASLab || true
echo "docs/screenshot-$name.png"
