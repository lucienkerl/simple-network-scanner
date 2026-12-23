#!/bin/zsh
# Builds the Mac app, signs it, has Apple notarize it and writes DMG (first install) and ZIP (automatic update) to build/release.
#   NOTARY_PROFILE   profile created with "xcrun notarytool store-credentials". Without it the app is only signed.
#   NOTARY_KEYCHAIN  keychain that holds the profile, if it is not the login keychain
set -euo pipefail
cd "$(dirname "$0")"
identity="Developer ID Application"; out=build/release; app="$out/Simple Network Scanner.app"
rm -rf $out; mkdir -p $out
xcodebuild -project NetworkScanner.xcodeproj -scheme NetworkScanner -configuration Release -derivedDataPath build -destination 'generic/platform=macOS' -quiet build
ditto "build/Build/Products/Release/Simple Network Scanner.app" "$app"
codesign --force --options runtime --timestamp --sign "$identity" "$app"
codesign --verify --strict --deep "$app"

keychain=(); [[ -n "${NOTARY_KEYCHAIN:-}" ]] && keychain=(--keychain "$NOTARY_KEYCHAIN")
notarize() { xcrun notarytool submit "$1" --keychain-profile "$NOTARY_PROFILE" $keychain --wait; }
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  ditto -c -k --keepParent "$app" $out/notarize.zip; notarize $out/notarize.zip; rm $out/notarize.zip
  xcrun stapler staple "$app"
fi
ditto -c -k --keepParent "$app" $out/SimpleNetworkScanner-mac.zip

stage=$(mktemp -d); ditto "$app" "$stage/${app:t}"; ln -s /Applications $stage/Applications
hdiutil create -quiet -volname "Simple Network Scanner" -srcfolder $stage -format UDZO -ov $out/SimpleNetworkScanner-mac.dmg; rm -r $stage
codesign --timestamp --sign "$identity" $out/SimpleNetworkScanner-mac.dmg
if [[ -n "${NOTARY_PROFILE:-}" ]]; then notarize $out/SimpleNetworkScanner-mac.dmg; xcrun stapler staple $out/SimpleNetworkScanner-mac.dmg; fi
ls -lh $out
