# Simple Network Scanner

Lists the devices on your network with IP address, MAC address, vendor and open ports. Native app for macOS, with a Windows version in progress. English and German.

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

There is no background service. Scans run only when you start them, and the results stay on your computer.

Only scan networks you are allowed to scan.

## Status

| | |
| --- | --- |
| macOS | Version 0.4, macOS 15 or later |
| Windows | In progress, see [Windows/README.md](Windows/README.md) |

There are no downloads yet. Until then you can build the app yourself.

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

## License

[MIT](LICENSE). The vendor list `oui.tsv` is based on the public IEEE registry of MAC address blocks and is not covered by this license.
