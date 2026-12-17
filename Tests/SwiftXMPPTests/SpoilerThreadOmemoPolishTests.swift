//
// SwiftXMPP — an XMPP client core written from the specifications.
// Copyright (C) 2026 Simcast Inc.
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// This program is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public License
// for more details.
//

import Foundation
import XCTest
@testable import SwiftXMPP

final class SpoilerThreadOmemoPolishTests: XCTestCase {
    private final class MockDirectory: OMEMOBundleSource {
        var bundles: [String: [UInt32: OMEMOBundle]] = [:]
        var extraBrokenDevices: [String: [UInt32]] = [:]

        func publish(_ engine: OMEMOEngine, for jid: String, stripOPKs: Bool = false) async throws {
            let raw = try await engine.bundle()
            let bundle = stripOPKs
                ? OMEMOBundle(
                    signedPreKeyID: raw.signedPreKeyID,
                    signedPreKeyPublic: raw.signedPreKeyPublic,
                    signedPreKeySignature: raw.signedPreKeySignature,
                    identityKey: raw.identityKey,
                    preKeys: []
                )
                : raw
            bundles[jid, default: [:]][engine.deviceID] = bundle
        }

        func bundle(for jid: String, deviceID: UInt32) async throws -> OMEMOBundle {
            guard let b = bundles[jid]?[deviceID] else { throw OMEMOError.malformedMessage }
            return b
        }

        func deviceIDs(for jid: String) async throws -> [UInt32] {
            var ids = Array(bundles[jid]?.keys ?? Dictionary<UInt32, OMEMOBundle>().keys)
            ids.append(contentsOf: extraBrokenDevices[jid] ?? [])
            return ids
        }
    }

    func testSpoilerAndThreadParsing() {
        let withHint = Stanza("message", ["type": "chat", "from": "bob@example.org", "to": "alice@example.org", "id": "s1"], children: [
            Stanza("body", text: "The butler did it."),
            Stanza("thread", text: "thread-42"),
            Stanza("spoiler", ["xmlns": "urn:xmpp:spoiler:0"], text: "Ending reveal"),
        ])
        let msg1 = Message(from: withHint, ourBareJID: "alice@example.org")
        XCTAssertEqual(msg1?.isSpoiler, true)
        XCTAssertEqual(msg1?.spoilerHint, "Ending reveal")
        XCTAssertEqual(msg1?.threadID, "thread-42")

        let emptyHint = Stanza("message", ["type": "chat", "from": "bob@example.org", "to": "alice@example.org", "id": "s2"], children: [
            Stanza("body", text: "Hidden"),
            Stanza("thread", text: "   "),
            Stanza("spoiler", ["xmlns": "urn:xmpp:spoiler:0"]),
        ])
        let msg2 = Message(from: emptyHint, ourBareJID: "alice@example.org")
        XCTAssertEqual(msg2?.isSpoiler, true)
        XCTAssertNil(msg2?.spoilerHint)
        XCTAssertNil(msg2?.threadID)
    }

    func testOMEMOEncryptsToOwnSiblingDeviceAndToleratesStaleDevice() async throws {
        let dir = MockDirectory()
        let alicePhone = OMEMOEngine(identity: IdentityKey(), deviceID: 1001)
        let aliceLaptop = OMEMOEngine(identity: IdentityKey(), deviceID: 1002)
        let bob = OMEMOEngine(identity: IdentityKey(), deviceID: 2001)
        await alicePhone.setBundleSource(dir)
        await aliceLaptop.setBundleSource(dir)
        await bob.setBundleSource(dir)
        try await dir.publish(alicePhone, for: "alice@example.org")
        try await dir.publish(aliceLaptop, for: "alice@example.org")
        try await dir.publish(bob, for: "bob@example.org")
        // Add a stale device ID for Bob with no bundle: encryption should still succeed for bob (2001) & aliceLaptop (1002).
        dir.extraBrokenDevices["bob@example.org"] = [2999]

        let encrypted = try await alicePhone.encryptAndPersist(
            Data("multi-device secret".utf8),
            for: "bob@example.org",
            ownJID: "alice@example.org",
            allowPartialDevices: true,
            persist: nil
        )
        let bobPlain = try await bob.decrypt(encrypted, from: "alice@example.org")
        let siblingPlain = try await aliceLaptop.decrypt(encrypted, from: "alice@example.org")
        XCTAssertEqual(bobPlain, Data("multi-device secret".utf8))
        XCTAssertEqual(siblingPlain, Data("multi-device secret".utf8))
    }

    func testOMEMO3DHFallbackWhenBundleHasNoOneTimePreKeys() async throws {
        let dir = MockDirectory()
        let alice = OMEMOEngine(identity: IdentityKey(), deviceID: 1001)
        let bob = OMEMOEngine(identity: IdentityKey(), deviceID: 2001)
        await alice.setBundleSource(dir)
        await bob.setBundleSource(dir)
        // Publish Bob's bundle with zero one-time prekeys -> initiator uses 3-DH (preKeyId == nil).
        try await dir.publish(bob, for: "bob@example.org", stripOPKs: true)

        let encrypted = try await alice.encrypt(Data("3-DH works".utf8), for: "bob@example.org")
        let decrypted = try await bob.decrypt(encrypted, from: "alice@example.org")
        XCTAssertEqual(decrypted, Data("3-DH works".utf8))
    }
}
