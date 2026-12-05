#!/bin/bash
# Builds build/NASLab.app: binary, Info.plist, localizations, icon, images, Sparkle, signature.
# Usage: ./build.sh [version]
set -euo pipefail
cd "$(dirname "$0")"

APP=build/NASLab.app
VERSION=${1:-$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" Resources/Info.plist)}

swift build -c release --arch arm64 --arch x86_64
BIN=$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks"
cp "$BIN/Naslab" "$APP/Contents/MacOS/NASLab"
cp Resources/Info.plist "$APP/Contents/Info.plist"
cp -R Resources/en.lproj Resources/fr.lproj "$APP/Contents/Resources/"
cp Resources/AppIcon.icns Resources/buy-me-tokens.png "$APP/Contents/Resources/"
cp -R "$BIN/Sparkle.framework" "$APP/Contents/Frameworks/"

/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $(git rev-list --count HEAD 2>/dev/null || echo 1)" "$APP/Contents/Info.plist"
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/NASLab" 2>/dev/null || true

# The signing identity is read from the local, git-ignored .identite file.
IDENTITY=$(cat .identite 2>/dev/null || echo "-")
codesign --force --deep --options runtime --sign "$IDENTITY" "$APP/Contents/Frameworks/Sparkle.framework"
codesign --force --options runtime --sign "$IDENTITY" "$APP"
codesign --verify --deep --strict "$APP"
echo "$APP ($VERSION)"
