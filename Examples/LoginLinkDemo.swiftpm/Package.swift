// swift-tools-version: 5.9
//
// Login Links example app. Open this folder in Xcode (or Swift Playgrounds on
// a Mac) and run it on an iPhone, iPad or simulator. It depends on the
// SwiftXMPP package two directories up, so keep it inside its checkout, and
// keep that checkout's folder named swift-xmpp (the package identity of a
// local dependency is its folder name).

import PackageDescription
import AppleProductTypes

let package = Package(
    name: "LoginLinkDemo",
    platforms: [.iOS("17.0")],
    products: [
        .iOSApplication(
            name: "LoginLinkDemo",
            targets: ["AppModule"],
            bundleIdentifier: "org.swiftxmpp.LoginLinkDemo",
            displayVersion: "1.0",
            bundleVersion: "1",
            appIcon: .placeholder(icon: .chatMessage),
            accentColor: .presetColor(.blue),
            supportedDeviceFamilies: [.pad, .phone],
            supportedInterfaceOrientations: [.portrait, .landscapeRight, .landscapeLeft],
            capabilities: [
                .camera(purposeString: "The camera reads sign-in codes."),
            ]
        ),
    ],
    dependencies: [
        .package(path: "../.."),
    ],
    targets: [
        .executableTarget(
            name: "AppModule",
            dependencies: [.product(name: "SwiftXMPP", package: "swift-xmpp")],
            path: "."
        ),
    ]
)
