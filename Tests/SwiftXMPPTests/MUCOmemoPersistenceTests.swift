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
        var extraDevicesWithoutBundles: [String: [UInt32]] = [:]

        func publish(_ engine: OMEMOEngine, for jid: String) async throws {
            let bundle = try await engine.bundle()
            bundles[jid, default: [:]][engine.deviceID] = bundle
        }

        func bundle(for jid: String, deviceID: UInt32) async throws -> OMEMOBundle {
            guard let b = bundles[jid]?[deviceID] else { throw OMEMOError.malformedMessage }
            return b
        }

        func deviceIDs(for jid: String) async throws -> [UInt32] {
            var ids = Array(bundles[jid]?.keys ?? Dictionary<UInt32, OMEMOBundle>().keys)
            ids.append(contentsOf: extraDevicesWithoutBundles[jid] ?? [])
            return ids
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

    func testEncryptAndPersistRollsBackOnPersistFailure() async throws {
        let dir = MockDirectory()
        let alice = OMEMOEngine(identity: IdentityKey(), deviceID: 1001)
        let bob = OMEMOEngine(identity: IdentityKey(), deviceID: 2002)
        await alice.setBundleSource(dir)
        await bob.setBundleSource(dir)
        try await dir.publish(bob, for: "bob@example.org")

        // Simulate Keychain/disk failure on persist — must throw and leave ratchet uncommitted.
        do {
            _ = try await alice.encryptAndPersist(Data("fail".utf8), for: "bob@example.org") { _, _ in
                throw OMEMOError.storageUnavailable
            }
            XCTFail("Expected storageUnavailable")
        } catch OMEMOError.storageUnavailable {}

        // Retrying when storage succeeds must still start cleanly with a PreKeySignalMessage.
        var savedRev: UInt64 = 0
        let msg = try await alice.encryptAndPersist(Data("retry ok".utf8), for: "bob@example.org") { rev, _ in
            savedRev = rev
        }
        XCTAssertEqual(savedRev, 1)
        XCTAssertTrue(msg.keys.first?.isPreKey ?? false)
        let decrypted = try await bob.decrypt(msg, from: "alice@example.org")
        XCTAssertEqual(decrypted, Data("retry ok".utf8))
    }

    func testTamperedPreKeyMessageDoesNotConsumeOneTimePreKey() async throws {
        let dir = MockDirectory()
        let alice = OMEMOEngine(identity: IdentityKey(), deviceID: 1001)
        let bob = OMEMOEngine(identity: IdentityKey(), deviceID: 2002)
        await alice.setBundleSource(dir)
        await bob.setBundleSource(dir)
        try await dir.publish(bob, for: "bob@example.org")

        let genuine = try await alice.encrypt(Data("authentic".utf8), for: "bob@example.org")
        XCTAssertTrue(genuine.keys.first?.isPreKey ?? false)

        // Tamper with the AES-GCM payload so SignalMessage MAC passes X3DH but AEAD fails.
        var badPayload = Data(genuine.payload!)
        badPayload[badPayload.startIndex] ^= 0xFF
        let tampered = EncryptedElement.Message(
            senderDeviceID: genuine.senderDeviceID,
            keys: genuine.keys,
            payload: badPayload,
            iv: genuine.iv
        )
        do {
            _ = try await bob.decrypt(tampered, from: "alice@example.org")
            XCTFail("Tampered payload should fail decryption")
        } catch {}

        // The genuine message with the exact same OPK must still decrypt!
        let plain = try await bob.decrypt(genuine, from: "alice@example.org")
        XCTAssertEqual(plain, Data("authentic".utf8))
    }

    func testPartialMultiDeviceFailureDoesNotMutateSessions() async throws {
        let dir = MockDirectory()
        let alice = OMEMOEngine(identity: IdentityKey(), deviceID: 1001)
        let bob1 = OMEMOEngine(identity: IdentityKey(), deviceID: 2001)
        let bob2 = OMEMOEngine(identity: IdentityKey(), deviceID: 2002)
        await alice.setBundleSource(dir)
        try await dir.publish(bob1, for: "bob@example.org")
        // Advertise device 2002 without publishing its bundle yet -> triggers partial failure.
        dir.extraDevicesWithoutBundles["bob@example.org"] = [2002]

        do {
            _ = try await alice.encrypt(Data("should fail atomically".utf8), for: "bob@example.org")
            XCTFail("Expected bundle fetch failure for device 2002")
        } catch {}

        // Now publish bob2's bundle and retry: bob1 must still receive a valid PreKeySignalMessage!
        dir.extraDevicesWithoutBundles["bob@example.org"] = []
        try await dir.publish(bob2, for: "bob@example.org")
        let msg = try await alice.encrypt(Data("atomic retry".utf8), for: "bob@example.org")
        let d1 = try await bob1.decrypt(msg, from: "alice@example.org")
        let d2 = try await bob2.decrypt(msg, from: "alice@example.org")
        XCTAssertEqual(d1, Data("atomic retry".utf8))
        XCTAssertEqual(d2, Data("atomic retry".utf8))
    }

    func testSnapshotValidationRejectsMismatchedIdentityAndCorruptCounters() async throws {
        let id1 = IdentityKey()
        let id2 = IdentityKey()
        let engine = OMEMOEngine(identity: id1, deviceID: 1001)
        let validState = try await engine.exportState()

        // Wrong deviceID must fail.
        XCTAssertThrowsError(try OMEMOEngine(identity: id1, deviceID: 9999, stateData: validState))
        // Wrong identity must fail.
        XCTAssertThrowsError(try OMEMOEngine(identity: id2, deviceID: 1001, stateData: validState))

        // Negative sendCount in DoubleRatchet.Snapshot must throw instead of trapping.
        let badSnap = DoubleRatchet.Snapshot(
            rootKey: Data(repeating: 1, count: 32),
            sendingChainKey: nil,
            receivingChainKey: nil,
            selfRatchetPrivate: Data(repeating: 2, count: 32),
            remoteRatchetPublic: nil,
            selfIdentity: Data(repeating: 3, count: 32),
            remoteIdentity: Data(repeating: 4, count: 32),
            sendCount: -1,
            receiveCount: 0,
            previousSendCount: 0,
            skipped: []
        )
        XCTAssertThrowsError(try DoubleRatchet(snapshot: badSnap))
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

    func testRoomMessageValidationSubjectSpoofingAndIDPrecedence() {
        // Malformed empty room JID must be rejected.
        let malformed = Stanza("message", ["type": "groupchat", "from": "/alice"], children: [Stanza("body", text: "Hi")])
        XCTAssertNil(RoomMessage(from: malformed))

        // Message with BOTH <body> and <subject> is NOT a room subject change (XEP-0045 §7.2.16).
        let spoofedSubject = Stanza("message", ["type": "groupchat", "from": "Dev@Conference.Example.ORG/alice", "id": "sender-id"], children: [
            Stanza("body", text: "Hello room!"),
            Stanza("subject", text: "Spoofed topic"),
            Stanza("origin-id", ["xmlns": "urn:xmpp:sid:0", "id": "orig-1"]),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "id": "", "by": "dev@conference.example.org"]),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "id": "srv-1", "by": "dev@conference.example.org"]),
            Stanza("delay", ["xmlns": "urn:xmpp:delay", "stamp": "2026-12-17T10:00:00Z"]),
        ])
        let roomMsg = RoomMessage(from: spoofedSubject)
        XCTAssertEqual(roomMsg?.roomJID, "dev@conference.example.org")
        XCTAssertEqual(roomMsg?.senderNick, "alice")
        XCTAssertEqual(roomMsg?.body, "Hello room!")
        XCTAssertNil(roomMsg?.subject)
        XCTAssertEqual(roomMsg?.id, "srv-1") // room stanza-id beats sender-controlled id
        XCTAssertEqual(roomMsg?.stanzaID, "srv-1")
        XCTAssertEqual(roomMsg?.originID, "orig-1")
        XCTAssertEqual(roomMsg?.isDelayed, true)

        // Empty <body/> + <subject> is also NOT a room subject change (XEP-0045 §7.2.16).
        let emptyBodySubject = Stanza("message", ["type": "groupchat", "from": "dev@conference.example.org/mallory"], children: [
            Stanza("body"),
            Stanza("subject", text: "Spoofed via empty body"),
        ])
        XCTAssertNil(RoomMessage(from: emptyBodySubject))

        // Pure subject change (no <body>) is accepted.
        let topicChange = Stanza("message", ["type": "groupchat", "from": "dev@conference.example.org/mod"], children: [
            Stanza("subject", text: "Welcome!"),
        ])
        XCTAssertEqual(RoomMessage(from: topicChange)?.subject, "Welcome!")

        // Presence type="error" and type="probe" must NOT be classified as .online.
        let errPres = Stanza("presence", ["type": "error", "from": "dev@conference.example.org/alice"], children: [
            Stanza("x", ["xmlns": "http://jabber.org/protocol/muc#user"]),
        ])
        XCTAssertNil(RoomPresence(from: errPres))

        let presStanza = Stanza("presence", ["from": "Dev@Conference.Example.ORG/alice"], children: [
            Stanza("x", ["xmlns": "http://jabber.org/protocol/muc#user"], children: [
                Stanza("item", ["affiliation": "member", "role": "participant"]),
                Stanza("status", ["code": "110"]),
            ]),
        ])
        let pres = RoomPresence(from: presStanza)
        XCTAssertEqual(pres?.roomJID, "dev@conference.example.org")
        XCTAssertEqual(pres?.nick, "alice")
        XCTAssertEqual(pres?.isSelf, true)
        XCTAssertEqual(pres?.availability, .online)
    }

    func testBookmarkPublishOptionsAndRoundTrip() {
        let bookmark = RoomBookmark(jid: "General@Conference.Example.ORG", name: "General", nick: "alice", autoJoin: true, password: "secret")
        let pubsub = XMPPSession.buildSaveBookmarkPubSub(bookmark)!

        // Verify mandatory XEP-0402 <publish-options> (whitelist access, persist_items, max_items=max).
        let options = pubsub.child("publish-options")?.child("x", xmlns: "jabber:x:data")
        XCTAssertNotNil(options)
        let optionValues = Dictionary(uniqueKeysWithValues: (options?.childrenNamed("field") ?? []).compactMap { f -> (String, String)? in
            guard let v = f["var"], let val = f.childText("value") else { return nil }
            return (v, val)
        })
        XCTAssertEqual(optionValues["FORM_TYPE"], "http://jabber.org/protocol/pubsub#publish-options")
        XCTAssertEqual(optionValues["pubsub#access_model"], "whitelist")
        XCTAssertEqual(optionValues["pubsub#persist_items"], "true")
        XCTAssertEqual(optionValues["pubsub#max_items"], "max")
        XCTAssertEqual(optionValues["pubsub#send_last_published_item"], "never")

        let items = Stanza("items", ["node": "urn:xmpp:bookmarks:1"], children: [
            pubsub.child("publish")!.child("item")!,
        ])
        let iq = Stanza("iq", ["type": "result"], children: [
            Stanza("pubsub", ["xmlns": "http://jabber.org/protocol/pubsub"], children: [items]),
        ])
        let parsed = XMPPSession.parseBookmarks(iq)
        XCTAssertEqual(parsed, [bookmark])

        // Wrong PubSub node must return empty.
        let wrongNodeIQ = Stanza("iq", ["type": "result"], children: [
            Stanza("pubsub", ["xmlns": "http://jabber.org/protocol/pubsub"], children: [
                Stanza("items", ["node": "urn:xmpp:other:0"], children: [pubsub.child("publish")!.child("item")!]),
            ]),
        ])
        XCTAssertTrue(XMPPSession.parseBookmarks(wrongNodeIQ).isEmpty)

        // Empty nick or invalid room JID must be rejected by join builder.
        XCTAssertNil(XMPPSession.buildJoinRoomPresence(roomJID: "general@conference.example.org", nickname: "   "))
        XCTAssertNil(XMPPSession.buildJoinRoomPresence(roomJID: "/invalid", nickname: "alice"))
    }

    func testMessageNormalizesEmptyAttributeIDsToNil() {
        let stanza = Stanza("message", ["type": "chat", "from": "bob@example.org", "to": "alice@example.org", "id": ""], children: [
            Stanza("body", text: "Hi"),
            Stanza("origin-id", ["xmlns": "urn:xmpp:sid:0", "id": ""]),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "id": "", "by": "alice@example.org"]),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "id": "valid-sid", "by": "alice@example.org"]),
            Stanza("reply", ["xmlns": "urn:xmpp:reply:0", "id": ""]),
            Stanza("replace", ["xmlns": "urn:xmpp:message-correct:0", "id": ""]),
        ])
        let msg = Message(from: stanza, ourBareJID: "alice@example.org")
        XCTAssertNotNil(msg)
        XCTAssertEqual(msg?.stanzaID, "valid-sid")
        XCTAssertNil(msg?.originID)
        XCTAssertNil(msg?.replyToID)
        XCTAssertNil(msg?.replacesID)
        XCTAssertEqual(msg?.isEncrypted, false)
    }

    func testOutgoingOMEMOCarbonRoutesToRecipientAsOutgoing() {
        let innerSent = Stanza("message", ["type": "chat", "from": "Alice@Example.ORG/laptop", "to": "Bob@Example.ORG/phone", "id": "c1"], children: [
            Stanza("encrypted", ["xmlns": "eu.siacs.conversations.axolotl"]),
        ])
        let carbon = Stanza("message", ["from": "alice@example.org", "to": "alice@example.org/mobile"], children: [
            Stanza("sent", ["xmlns": "urn:xmpp:carbons:2"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [innerSent]),
            ]),
        ])
        let unwrapped = XMPPSession.unwrapCarbon(carbon, ourBareJID: "alice@example.org")!
        let sentRouting = XMPPSession.encryptedMessageRouting(unwrapped, ourBareJID: "alice@example.org")
        XCTAssertEqual(sentRouting.sender, "alice@example.org")
        XCTAssertEqual(sentRouting.counterpart, "bob@example.org")
        XCTAssertTrue(sentRouting.isOutgoing)

        let incoming = Stanza("message", ["type": "chat", "from": "Bob@Example.ORG/phone", "to": "alice@example.org/mobile", "id": "c2"], children: [
            Stanza("encrypted", ["xmlns": "eu.siacs.conversations.axolotl"]),
        ])
        let recvRouting = XMPPSession.encryptedMessageRouting(incoming, ourBareJID: "alice@example.org")
        XCTAssertEqual(recvRouting.sender, "bob@example.org")
        XCTAssertEqual(recvRouting.counterpart, "bob@example.org")
        XCTAssertFalse(recvRouting.isOutgoing)
    }

    func testMAMSkipsOMEMOAndEMEStanzas() {
        let encryptedInner = Stanza("message", ["type": "chat", "from": "bob@example.org", "to": "alice@example.org", "id": "m1"], children: [
            Stanza("encrypted", ["xmlns": "eu.siacs.conversations.axolotl"]),
            Stanza("body", text: "This message is OMEMO-encrypted."),
        ])
        let mamEnc = Stanza("message", ["from": "alice@example.org"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q1", "id": "arc-1"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [encryptedInner]),
            ]),
        ])
        XCTAssertNil(XMPPSession.unwrapMAMResult(mamEnc, ourBareJID: "alice@example.org"))

        let emeInner = Stanza("message", ["type": "chat", "from": "bob@example.org", "to": "alice@example.org", "id": "m2"], children: [
            Stanza("encryption", ["xmlns": "urn:xmpp:eme:0", "namespace": "eu.siacs.conversations.axolotl"]),
            Stanza("body", text: "This message is OMEMO-encrypted."),
        ])
        let mamEME = Stanza("message", ["from": "alice@example.org"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q1", "id": "arc-2"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [emeInner]),
            ]),
        ])
        XCTAssertNil(XMPPSession.unwrapMAMResult(mamEME, ourBareJID: "alice@example.org"))
    }

    func testRoomErrorParsesMUCJoinFailureAndWriterInvalidationBlocksWrites() throws {
        let errStanza = Stanza("presence", ["type": "error", "from": "Dev@Conference.Example.ORG/alice"], children: [
            Stanza("x", ["xmlns": "http://jabber.org/protocol/muc"]),
            Stanza("error", ["type": "cancel", "code": "409"], children: [
                Stanza("conflict", ["xmlns": "urn:ietf:params:xml:ns:xmpp-stanzas"]),
                Stanza("text", ["xmlns": "urn:ietf:params:xml:ns:xmpp-stanzas"], text: "Nickname already in use"),
            ]),
        ])
        let roomErr = RoomError(from: errStanza)
        XCTAssertEqual(roomErr?.roomJID, "dev@conference.example.org")
        XCTAssertEqual(roomErr?.nick, "alice")
        XCTAssertEqual(roomErr?.condition, "conflict")
        XCTAssertEqual(roomErr?.text, "Nickname already in use")

        final class InMemStore: OMEMOKeyStore {
            var state: Data?
            func loadIdentity() -> (identity: IdentityKey, deviceID: UInt32)? { nil }
            func saveIdentity(seed: Data, deviceID: UInt32) {}
            func loadState() throws -> Data? { state }
            func saveState(_ data: Data) throws { state = data }
        }
        let store = InMemStore()
        let writer = XMPPSession.SerializedOMEMOStateWriter(store: store)
        try writer.write(revision: 1, data: Data("v1".utf8))
        XCTAssertEqual(store.state, Data("v1".utf8))
        writer.invalidate()
        XCTAssertThrowsError(try writer.write(revision: 2, data: Data("v2".utf8)))
        XCTAssertEqual(store.state, Data("v1".utf8))
    }
}
