// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ScanKit",
    defaultLocalization: "en",
    platforms: [.macOS(.v15)],
    products: [.library(name: "ScanKit", targets: ["ScanKit"])],
    targets: [
        .target(name: "CPacket"),
        .target(name: "ScanKit", dependencies: ["CPacket"], resources: [.copy("Resources/oui.tsv"), .process("Resources/de.lproj"), .process("Resources/en.lproj")]),
        .executableTarget(name: "scancli", dependencies: ["ScanKit"]),
        .testTarget(name: "ScanKitTests", dependencies: ["ScanKit"])
    ],
    swiftLanguageModes: [.v5]
)
