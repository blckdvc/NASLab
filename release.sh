#!/bin/bash
# Publishes a version: build, zip, appcast, tag, push, GitHub release.
# Usage: ./release.sh 0.2.0
set -euo pipefail
cd "$(dirname "$0")"
VERSION=${1:?usage: ./release.sh <version>}
SPARKLE=.build/artifacts/sparkle/Sparkle/bin

[ -z "$(git status --porcelain)" ] || { echo "Commit your changes first."; exit 1; }

/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" Resources/Info.plist
git diff --quiet || git commit -am "Release $VERSION"
./build.sh "$VERSION"

rm -rf dist && mkdir dist
ditto -c -k --keepParent build/Naslab.app "dist/Naslab-$VERSION.zip"
"$SPARKLE/generate_appcast" dist \
  --download-url-prefix "https://github.com/blckdvc/Naslab/releases/download/v$VERSION/"

git tag "v$VERSION"
git push origin main "v$VERSION"
gh release create "v$VERSION" "dist/Naslab-$VERSION.zip" dist/appcast.xml \
  --repo blckdvc/Naslab --title "Naslab $VERSION" --generate-notes
echo "Released $VERSION"
