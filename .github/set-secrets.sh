#!/bin/zsh
# Stores the signing certificate and the notary credentials as secrets of the "release" environment on GitHub.
# Run it once, and again when the certificate or the app-specific password changes. Passwords are not shown or saved.
set -euo pipefail
repo=lucienkerl/simple-network-scanner; team=4JT3V7XVXM
store() { gh secret set "$1" --repo $repo --env release; }

print "Export the certificate first: Keychain Access > My Certificates > \"Developer ID Application\" > right-click > Export, format .p12."
vared -p "Path of the .p12 file (drag it here): " -c file
file=${(Q)${file%% #}}
[[ -f $file ]] || { print "File not found: $file"; exit 1; }
read -rs "certificate?Password of the .p12 file: "; print
if ! names=$(print -rn -- "$certificate" | openssl pkcs12 -in "$file" -passin stdin -nokeys -legacy 2>/dev/null || print -rn -- "$certificate" | openssl pkcs12 -in "$file" -passin stdin -nokeys 2>/dev/null); then print "Wrong password or not a .p12 file."; exit 1; fi
[[ $names == *"Developer ID Application"*$team* ]] || { print "The file does not contain the Developer ID certificate of team $team."; exit 1; }
[[ $names != *"Apple Development"* && $names != *"Apple Distribution"* ]] || { print "The file contains further certificates. Export only \"Developer ID Application\"."; exit 1; }

read -r "apple?Apple ID (email): "
read -rs "password?App-specific password: "; print
print "Checking the credentials with Apple"
xcrun notarytool history --apple-id "$apple" --password "$password" --team-id $team > /dev/null

base64 -i "$file" | store MAC_CERTIFICATE
print -rn -- "$certificate" | store MAC_CERTIFICATE_PASSWORD
print -rn -- "$apple" | store APPLE_ID
print -rn -- "$password" | store APPLE_APP_PASSWORD
print "Done. Delete $file or keep it in a safe place."
