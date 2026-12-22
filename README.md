# Simple Network Scanner

Lists the devices on your network with IP address, MAC address, vendor and open ports. Native app for macOS, and Windows. English and German.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="website/img/en-main-dark.webp">
  <img src="website/img/en-main.webp" alt="Main window after a scan, with the device list">
</picture>

The devices in the screenshot are made up.

## Features

- **Finding devices:** Your own network is filled in at launch. The scan checks every address with ping, ARP and open ports, so devices that do not answer ping show up as well.
- **Device details:** Works out what a device is from its vendor, Bonjour, open ports and web interface. Recognizes ESPHome, WLED, Shelly, Tasmota, Modbus TCP, Loxone, Synology, Proxmox, Home Assistant, cameras and printers, among others.
- **New and missing devices:** Each scan is compared with the previous one.
- **Newly Connected:** Shows only the device you connect next, with its IP address.
- **IP addresses that do not fit:** Finds devices on the same cable or Wi-Fi whose fixed address is outside your network.
- **Networks behind a VPN or Tailscale:** Scanned like your own. MAC addresses are available if you have SSH access to the router at the other end.
- **Also:** filter by service or port, your own ports, a check of all 65,535 TCP ports, names and notes, CSV export, Wake-on-LAN.

There is no background service. Scans run only when you start them, and the results stay on your computer. The only thing the app asks the Internet for is a new version, see [Updates](#updates).

Only scan networks you are allowed to scan.

## Download

| | |
| --- | --- |
| macOS 15 or later | [SimpleNetworkScanner-mac.dmg](https://github.com/lucienkerl/simple-network-scanner/releases/latest/download/SimpleNetworkScanner-mac.dmg) |
| Windows 10 and 11, Intel or AMD | [SimpleNetworkScanner-Setup-x64.exe](https://github.com/lucienkerl/simple-network-scanner/releases/latest/download/SimpleNetworkScanner-Setup-x64.exe) |
| Windows 11, ARM | [SimpleNetworkScanner-Setup-arm64.exe](https://github.com/lucienkerl/simple-network-scanner/releases/latest/download/SimpleNetworkScanner-Setup-arm64.exe) |

The Windows setup is not signed, so Windows may show a warning before the first start.

## Updates

At launch the app asks GitHub for the latest release, downloads it and installs it when you quit. You can turn this off under Settings > Updates. Downloads are checked against the checksum GitHub publishes, on the Mac also against the developer's signature.

## Building on a Mac

Open `NetworkScanner.xcodeproj` in Xcode and run the `NetworkScanner` scheme, or use the command line:

```sh
xcodebuild -project NetworkScanner.xcodeproj -scheme NetworkScanner -configuration Release -derivedDataPath build build
```

The app is then in `build/Build/Products/Release`.

The project file is generated from `project.yml`. After changing that file, run [`xcodegen`](https://github.com/yonaskolb/XcodeGen).

Tests for the scan core:

```sh
swift test --package-path ScanKit
```

| Folder | Content |
| --- | --- |
| `App` | Mac interface in SwiftUI |
| `ScanKit` | Scan core in Swift, with tests and the command line tool `scancli` |
| `Windows` | Windows version in C# and WinUI 3 |
| `website` | Landing page |

## Releasing

1. Raise the version in `project.yml` (then run `xcodegen`) and in `Windows/App/NetworkScanner.csproj`.
2. Push a tag, for example `git tag v0.5.1 && git push origin v0.5.1`. The [Release workflow](.github/workflows/release.yml) builds and tests both apps, has Apple notarize the Mac app and publishes everything as a GitHub release.

Started by hand under Actions, the workflow only builds and attaches the files to the run. The certificate and the Apple credentials are secrets of the environment `release`, stored with `.github/set-secrets.sh`. To build locally, run `NOTARY_PROFILE=<profile> ./release-mac.sh` on a Mac and `Windows\publish.ps1` on Windows.

## License

[MIT](LICENSE). The vendor list `oui.tsv` is based on the public IEEE registry of MAC address blocks and is not covered by this license.
