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
        ]
    ),
    .target(
        name: "ExeatFFI",
        dependencies: ["CExeat"]
    ),
    .executableTarget(
        name: "ExeatApp",
        dependencies: ["ExeatClient", "ExeatFFI"],
        resources: [
            .copy("Resources"),
        ]
    ),
])
#endif
