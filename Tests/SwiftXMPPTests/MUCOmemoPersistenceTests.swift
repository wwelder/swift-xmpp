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

final class MUCOmemoPersistenceTests: XCTestCase {
    private final class MockDirectory: OMEMOBundleSource {
        var bundles: [String: [UInt32: OMEMOBundle]] = [:]

        func publish(_ engine: OMEMOEngine, for jid: String) async throws {
            let bundle = try await engine.bundle()
            bundles[jid, default: [:]][engine.deviceID] = bundle
        }

        func bundle(for jid: String, deviceID: UInt32) async throws -> OMEMOBundle {
            guard let b = bundles[jid]?[deviceID] else { throw OMEMOError.malformedMessage }
            return b
        }

        func deviceIDs(for jid: String) async throws -> [UInt32] {
            Array(bundles[jid]?.keys ?? Dictionary<UInt32, OMEMOBundle>().keys)
        }
    }

    func testOMEMOStatePersistsAcrossEngineReplacement() async throws {
        let dir = MockDirectory()
        let aliceIdentity = IdentityKey()
        let bobIdentity = IdentityKey()
        let alice = OMEMOEngine(identity: aliceIdentity, deviceID: 1001)
        let bob = OMEMOEngine(identity: bobIdentity, deviceID: 2002)
        await alice.setBundleSource(dir)
        await bob.setBundleSource(dir)
        try await dir.publish(alice, for: "alice@example.org")
        try await dir.publish(bob, for: "bob@example.org")

        // 1. First message (PreKeySignalMessage) establishes session.
        let m1 = try await alice.encrypt(Data("hello before restart".utf8), for: "bob@example.org")
        let p1 = try await bob.decrypt(m1, from: "alice@example.org")
        XCTAssertEqual(p1, Data("hello before restart".utf8))

        // 2. Persist Bob's engine state and instantiate a brand-new engine (simulating relaunch).
        let bobSavedState = try await bob.exportState()
        let bobRestored = try OMEMOEngine(identity: bobIdentity, deviceID: 2002, stateData: bobSavedState)
        await bobRestored.setBundleSource(dir)

        // 3. Alice sends a follow-up ratchet message (non-prekey); restored Bob must decrypt it.
        let m2 = try await alice.encrypt(Data("hello after restart".utf8), for: "bob@example.org")
        XCTAssertFalse(m2.keys.first?.isPreKey ?? true)
        let p2 = try await bobRestored.decrypt(m2, from: "alice@example.org")
        XCTAssertEqual(p2, Data("hello after restart".utf8))

        // 4. Restored Bob replies to Alice; Alice must decrypt it.
        let m3 = try await bobRestored.encrypt(Data("reply from restored bob".utf8), for: "alice@example.org")
        let p3 = try await alice.decrypt(m3, from: "bob@example.org")
        XCTAssertEqual(p3, Data("reply from restored bob".utf8))
    }

    func testOMEMOThrowsWhenRecipientHasNoDevices() async throws {
        let dir = MockDirectory()
        let alice = OMEMOEngine(identity: IdentityKey(), deviceID: 1001)
        await alice.setBundleSource(dir)
        do {
            _ = try await alice.encrypt(Data("secret".utf8), for: "nobody@example.org")
            XCTFail("Expected noRecipientDevices error")
        } catch OMEMOError.noRecipientDevices {
            // Expected
        }
    }

    func testRoomMessageAndPresenceParsing() {
        let msgStanza = Stanza("message", ["type": "groupchat", "from": "dev@conference.example.org/alice", "id": "m1"], children: [
            Stanza("body", text: "Hello room!"),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "id": "srv-1", "by": "dev@conference.example.org"]),
            Stanza("delay", ["xmlns": "urn:xmpp:delay", "stamp": "2026-12-17T10:00:00Z"]),
        ])
        let roomMsg = RoomMessage(from: msgStanza)
        XCTAssertEqual(roomMsg?.roomJID, "dev@conference.example.org")
        XCTAssertEqual(roomMsg?.senderNick, "alice")
        XCTAssertEqual(roomMsg?.body, "Hello room!")
        XCTAssertEqual(roomMsg?.stanzaID, "srv-1")
        XCTAssertEqual(roomMsg?.isDelayed, true)

        let presStanza = Stanza("presence", ["from": "dev@conference.example.org/alice"], children: [
            Stanza("x", ["xmlns": "http://jabber.org/protocol/muc#user"], children: [
                Stanza("item", ["affiliation": "member", "role": "participant"]),
                Stanza("status", ["code": "110"]),
            ]),
        ])
        let pres = RoomPresence(from: presStanza)
        XCTAssertEqual(pres?.roomJID, "dev@conference.example.org")
        XCTAssertEqual(pres?.nick, "alice")
        XCTAssertEqual(pres?.affiliation, "member")
        XCTAssertEqual(pres?.role, "participant")
        XCTAssertEqual(pres?.isSelf, true)
        XCTAssertEqual(pres?.availability, .online)
    }

    func testBookmarkRoundTripAndJoinPresence() {
        let bookmark = RoomBookmark(jid: "general@conference.example.org", name: "General", nick: "alice", autoJoin: true)
        let pubsub = XMPPSession.buildSaveBookmarkPubSub(bookmark)
        let items = Stanza("items", ["node": "urn:xmpp:bookmarks:1"], children: [
            pubsub.child("publish")!.child("item")!,
        ])
        let iq = Stanza("iq", ["type": "result"], children: [
            Stanza("pubsub", ["xmlns": "http://jabber.org/protocol/pubsub"], children: [items]),
        ])
        let parsed = XMPPSession.parseBookmarks(iq)
        XCTAssertEqual(parsed, [bookmark])

        let join = XMPPSession.buildJoinRoomPresence(roomJID: "general@conference.example.org", nickname: "alice", maxHistoryStanzas: 25)
        XCTAssertEqual(join["to"], "general@conference.example.org/alice")
        XCTAssertEqual(join.child("x", xmlns: "http://jabber.org/protocol/muc")?.child("history")?["maxstanzas"], "25")
    }

    func testMessageNormalizesEmptyAttributeIDsToNil() {
        let stanza = Stanza("message", ["type": "chat", "from": "bob@example.org", "to": "alice@example.org", "id": ""], children: [
            Stanza("body", text: "Hi"),
            Stanza("origin-id", ["xmlns": "urn:xmpp:sid:0", "id": ""]),
            Stanza("reply", ["xmlns": "urn:xmpp:reply:0", "id": ""]),
            Stanza("replace", ["xmlns": "urn:xmpp:message-correct:0", "id": ""]),
        ])
        let msg = Message(from: stanza, ourBareJID: "alice@example.org")
        XCTAssertNotNil(msg)
        XCTAssertFalse(msg!.id.isEmpty)
        XCTAssertNil(msg?.originID)
        XCTAssertNil(msg?.replyToID)
        XCTAssertNil(msg?.replacesID)
        XCTAssertEqual(msg?.isEncrypted, false)
    }
}
