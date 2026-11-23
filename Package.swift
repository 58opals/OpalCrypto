// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "OpalCrypto",
    platforms: [
        .macOS("27.2"),
        .iOS("27.2"),
        .watchOS("27.2"),
        .tvOS("27.2"),
        .visionOS("27.2")
    ],
    products: [
        .library(
            name: "OpalCrypto",
            targets: ["OpalCrypto"]
        ),
        .executable(
            name: "OpalCryptoBenchmarks",
            targets: ["OpalCryptoBenchmarks"]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/58opals/OpalDiagnostics.git", revision: "393325d11591bf87c65288f7755337491b4b41b1")
    ],
    targets: [
        .target(
            name: "OpalCrypto",
            dependencies: [
                .product(name: "OpalDiagnostics", package: "OpalDiagnostics"),
                .target(
                    name: "OpalCryptoMetal",
                    condition: .when(platforms: [.macOS, .iOS, .tvOS, .visionOS])
                )
            ],
            resources: [
                .process("Resources")
            ]
        ),
        .target(
            name: "OpalCryptoMetal",
            exclude: [
                "MetalSchnorrBatchVerification.metal"
            ],
            resources: [
                .copy("Resources/MetalLibraryMarker.txt")
            ],
            plugins: [
                "MetalLibraryBuildPlugin"
            ]
        ),
        .executableTarget(
            name: "MetalLibraryCompilerTool",
            path: "Tools/MetalLibraryCompilerTool"
        ),
        .testTarget(
            name: "MetalLibraryCompilerToolTests",
            dependencies: ["MetalLibraryCompilerTool"]
        ),
        .plugin(
            name: "MetalLibraryBuildPlugin",
            capability: .buildTool(),
            dependencies: [
                "MetalLibraryCompilerTool"
            ]
        ),
        .executableTarget(
            name: "OpalCryptoBenchmarks",
            dependencies: [
                "OpalCrypto",
                .target(
                    name: "OpalCryptoMetal",
                    condition: .when(platforms: [.macOS, .iOS, .tvOS, .visionOS])
                )
            ]
        ),
        .testTarget(
            name: "OpalCryptoTests",
            dependencies: [
                "OpalCrypto",
                .product(name: "OpalDiagnostics", package: "OpalDiagnostics")
            ]
        )
    ]
)
