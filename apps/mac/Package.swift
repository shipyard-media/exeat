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
package.products.append(.executable(name: "ExeatApp", targets: ["ExeatApp"]))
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
    // SwiftUI views for the menu bar window. No Rust here.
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
])
#endif
