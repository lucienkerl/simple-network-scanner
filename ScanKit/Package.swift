// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ScanKit",
    platforms: [.macOS(.v15)],
    products: [.library(name: "ScanKit", targets: ["ScanKit"])],
    targets: [
        .target(name: "CPacket"),
        .target(name: "ScanKit", dependencies: ["CPacket"], resources: [.copy("Resources/oui.tsv")]),
        .executableTarget(name: "scancli", dependencies: ["ScanKit"]),
        .testTarget(name: "ScanKitTests", dependencies: ["ScanKit"])
    ],
    swiftLanguageModes: [.v5]
)
