// swift-tools-version: 5.9
import PackageDescription

var package = Package(
    name: "Exeat",
    products: [
        .library(name: "ExeatClient", targets: ["ExeatClient"]),
    ],
    targets: [
        .target(name: "ExeatClient"),
        .testTarget(
            name: "ExeatClientTests",
            dependencies: ["ExeatClient"]
        ),
    ]
)

#if os(macOS)
package.platforms = [.macOS(.v14)]
package.products.append(contentsOf: [
    .executable(name: "ExeatApp", targets: ["ExeatApp"]),
    .executable(name: "ExeatSnapshots", targets: ["ExeatSnapshots"]),
])
package.targets.append(contentsOf: [
    .target(
        name: "CExeat",
        path: "Sources/CExeat",
        publicHeadersPath: "include",
        linkerSettings: [
            .linkedLibrary("exeat_ffi"),
            // dist/ is where scripts/build-xcframework.sh writes the universal
            // libexeat_ffi.a. On macOS `swift test` builds ExeatApp too, so the
            // search path has to be here rather than only on the command line.
            .unsafeFlags(["-L", Context.packageDirectory + "/../../dist"]),
        ]
    ),
    .target(
        name: "ExeatFFI",
        dependencies: ["CExeat"]
    ),
    // SwiftUI views shared by the app and the snapshot tool. No Rust here,
    // so ExeatSnapshots builds without dist/libexeat_ffi.a.
    .target(
        name: "ExeatUI",
        dependencies: ["ExeatClient"]
    ),
    .executableTarget(
        name: "ExeatApp",
        dependencies: ["ExeatClient", "ExeatUI", "ExeatFFI"],
        resources: [
            .copy("Resources"),
        ]
    ),
    // `swift run -c release ExeatSnapshots <dir>` writes every popover state
    // as light and dark @2x PNGs. scripts/app-screenshots.sh wraps it.
    .executableTarget(
        name: "ExeatSnapshots",
        dependencies: ["ExeatClient", "ExeatUI"]
    ),
])
#endif
