// Copyright (C) 2026 Simcast Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

import XCTest
@testable import SwiftXMPP

final class MessageExtensionTests: XCTestCase {
    func testPresenceRetainsResource() {
        let online = ContactPresence(from: Stanza("presence", ["from": "bob@example.org/phone"], children: [
            Stanza("show", text: "chat"),
            Stanza("status", text: "Available"),
        ]))
        XCTAssertEqual(online.jid, "bob@example.org")
        XCTAssertEqual(online.resource, "phone")
        XCTAssertEqual(online.availability, .chat)
        XCTAssertEqual(online.status, "Available")

        let offline = ContactPresence(from: Stanza("presence", ["from": "bob@example.org/laptop", "type": "unavailable"]))
        XCTAssertEqual(offline.jid, "bob@example.org")
        XCTAssertEqual(offline.resource, "laptop")
        XCTAssertEqual(offline.availability, .offline)

        let bare = ContactPresence(from: Stanza("presence", ["from": "bob@example.org"]))
        XCTAssertEqual(bare.jid, "bob@example.org")
        XCTAssertNil(bare.resource)
        XCTAssertEqual(bare.availability, .online)
    }

    func testMessageParsesStandardExtensionsAndSelectsOwnArchiveStanzaID() {
        let stanza = Stanza("message", ["from": "bob@example.org/phone", "to": "alice@example.org", "type": "chat", "id": "m-2"], children: [
            Stanza("body", text: "Updated photo"),
            Stanza("origin-id", ["xmlns": "urn:xmpp:sid:0", "id": "orig-2"]),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "by": "bob@example.org", "id": "bob-archive-1"]),
            Stanza("stanza-id", ["xmlns": "urn:xmpp:sid:0", "by": "alice@example.org", "id": "alice-archive-99"]),
            Stanza("reply", ["xmlns": "urn:xmpp:reply:0", "to": "alice@example.org", "id": "m-1"]),
            Stanza("replace", ["xmlns": "urn:xmpp:message-correct:0", "id": "m-0"]),
            Stanza("x", ["xmlns": "jabber:x:oob"], children: [Stanza("url", text: "https://files.example.org/pic.jpg")]),
            Stanza("request", ["xmlns": "urn:xmpp:receipts"]),
            Stanza("markable", ["xmlns": "urn:xmpp:chat-markers:0"]),
        ])
        let msg = Message(from: stanza, ourBareJID: "alice@example.org")
        XCTAssertEqual(msg?.id, "m-2")
        XCTAssertEqual(msg?.senderFullJID, "bob@example.org/phone")
        XCTAssertEqual(msg?.originID, "orig-2")
        XCTAssertEqual(msg?.stanzaID, "alice-archive-99")
        XCTAssertEqual(msg?.replyToID, "m-1")
        XCTAssertEqual(msg?.replacesID, "m-0")
        XCTAssertEqual(msg?.oobURLs, ["https://files.example.org/pic.jpg"])
        XCTAssertEqual(msg?.requestsReceipt, true)
        XCTAssertEqual(msg?.isMarkable, true)
        XCTAssertEqual(msg?.isOutgoing, false)

        // Captionless OOB attachment is accepted and falls back body to the URL.
        let oobOnly = Stanza("message", ["from": "bob@example.org/phone", "to": "alice@example.org", "type": "chat", "id": "m-oob"], children: [
            Stanza("x", ["xmlns": "jabber:x:oob"], children: [Stanza("url", text: "https://files.example.org/only.png")]),
        ])
        let oobMsg = Message(from: oobOnly, ourBareJID: "alice@example.org")
        XCTAssertEqual(oobMsg?.body, "https://files.example.org/only.png")
        XCTAssertEqual(oobMsg?.oobURLs, ["https://files.example.org/only.png"])
    }

    func testMAMUnwrapPreservesMessagesReactionsRetractionsAndNumericFin() {
        let inner = Stanza("message", ["from": "bob@example.org/res", "to": "alice@example.org", "type": "chat", "id": "m-10"], children: [
            Stanza("body", text: "Archived hello"),
        ])
        let validMAM = Stanza("message", ["to": "alice@example.org/device", "from": "alice@example.org"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q-1", "id": "arch-10"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [
                    Stanza("delay", ["xmlns": "urn:xmpp:delay", "stamp": "2026-12-17T01:02:03.456Z"]),
                    inner,
                ]),
            ]),
        ])
        let unwrapped = XMPPSession.unwrapMAMResult(validMAM, ourBareJID: "alice@example.org")
        XCTAssertEqual(unwrapped?.queryID, "q-1")
        guard case let .message(archivedMsg)? = unwrapped?.entry else {
            return XCTFail("Expected archived message")
        }
        XCTAssertEqual(archivedMsg.body, "Archived hello")
        XCTAssertEqual(archivedMsg.stanzaID, "arch-10")

        // Archived retraction is preserved for replay.
        let retractMAM = Stanza("message", ["to": "alice@example.org/device", "from": "alice@example.org"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q-1", "id": "arch-11"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [
                    Stanza("message", ["from": "bob@example.org/res", "to": "alice@example.org", "type": "chat"], children: [
                        Stanza("retract", ["xmlns": "urn:xmpp:message-retract:1", "id": "m-10"]),
                    ]),
                ]),
            ]),
        ])
        let unwrappedRetract = XMPPSession.unwrapMAMResult(retractMAM, ourBareJID: "alice@example.org")
        XCTAssertEqual(unwrappedRetract?.entry, .retraction(RetractionEvent(jid: "bob@example.org", targetMessageID: "m-10", isOutgoing: false)))

        // Reject spoofed MAM result from another JID (XEP-0313 §4.1.2).
        let spoofedMAM = Stanza("message", ["to": "alice@example.org/device", "from": "mallory@example.org"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q-1", "id": "arch-12"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [inner]),
            ]),
        ])
        XCTAssertNil(XMPPSession.unwrapMAMResult(spoofedMAM, ourBareJID: "alice@example.org"))

        // Numeric XML boolean `complete='1'` is treated as complete.
        let finIQ = Stanza("iq", ["type": "result", "id": "iq-1"], children: [
            Stanza("fin", ["xmlns": "urn:xmpp:mam:2", "complete": "1"], children: [
                Stanza("set", ["xmlns": "http://jabber.org/protocol/rsm"], children: [
                    Stanza("first", text: "arch-10"),
                    Stanza("last", text: "arch-11"),
                ]),
            ]),
        ])
        let entries = [unwrapped?.entry, unwrappedRetract?.entry].compactMap { $0 }
        let page = XMPPSession.parseArchiveFin(finIQ, entries: entries)
        XCTAssertTrue(page.isComplete)
        XCTAssertEqual(page.firstID, "arch-10")
        XCTAssertEqual(page.lastID, "arch-11")
        XCTAssertEqual(page.entries.count, 2)
        XCTAssertEqual(page.messages.count, 1)
    }

    func testChatStatesReceiptsMarkersReactionsRetractionsAndSentCarbons() {
        let composing = Stanza("message", ["from": "bob@example.org/phone", "type": "chat"], children: [
            Stanza("composing", ["xmlns": "http://jabber.org/protocol/chatstates"]),
        ])
        XCTAssertEqual(XMPPSession.parseChatState(composing, ourBareJID: "alice@example.org"), ChatStateEvent(jid: "bob@example.org", state: .composing))

        // Outgoing sent carbon chat state is ignored.
        let ownComposing = Stanza("message", ["from": "alice@example.org/laptop", "to": "bob@example.org", "type": "chat"], children: [
            Stanza("composing", ["xmlns": "http://jabber.org/protocol/chatstates"]),
        ])
        XCTAssertNil(XMPPSession.parseChatState(ownComposing, ourBareJID: "alice@example.org"))

        let receipt = Stanza("message", ["from": "bob@example.org/phone", "type": "chat"], children: [
            Stanza("received", ["xmlns": "urn:xmpp:receipts", "id": "msg-1"]),
        ])
        XCTAssertEqual(XMPPSession.parseReceipt(receipt, ourBareJID: "alice@example.org"), ReceiptEvent(jid: "bob@example.org", messageID: "msg-1"))

        // Outgoing sent carbon displayed marker preserves peer and outgoing direction.
        let sentDisplayed = Stanza("message", ["from": "alice@example.org/laptop", "to": "bob@example.org", "type": "chat"], children: [
            Stanza("displayed", ["xmlns": "urn:xmpp:chat-markers:0", "id": "msg-2"]),
        ])
        XCTAssertEqual(
            XMPPSession.parseChatMarker(sentDisplayed, ourBareJID: "alice@example.org"),
            ChatMarkerEvent(jid: "bob@example.org", messageID: "msg-2", kind: .displayed, isOutgoing: true)
        )

        // Error stanzas are ignored.
        let errorMarker = Stanza("message", ["from": "bob@example.org/phone", "to": "alice@example.org", "type": "error"], children: [
            Stanza("displayed", ["xmlns": "urn:xmpp:chat-markers:0", "id": "msg-2"]),
        ])
        XCTAssertNil(XMPPSession.parseChatMarker(errorMarker, ourBareJID: "alice@example.org"))

        let reactions = Stanza("message", ["from": "bob@example.org/phone", "to": "alice@example.org", "type": "chat"], children: [
            Stanza("reactions", ["xmlns": "urn:xmpp:reactions:0", "id": "msg-3"], children: [
                Stanza("reaction", text: "👍"),
                Stanza("reaction", text: "🎉"),
            ]),
        ])
        XCTAssertEqual(
            XMPPSession.parseReaction(reactions, ourBareJID: "alice@example.org"),
            ReactionEvent(jid: "bob@example.org", targetMessageID: "msg-3", emojis: ["👍", "🎉"], isOutgoing: false)
        )

        let retractV1 = Stanza("message", ["from": "alice@example.org/laptop", "to": "bob@example.org", "type": "chat"], children: [
            Stanza("retract", ["xmlns": "urn:xmpp:message-retract:1", "id": "msg-4"]),
        ])
        XCTAssertEqual(
            XMPPSession.parseRetraction(retractV1, ourBareJID: "alice@example.org"),
            RetractionEvent(jid: "bob@example.org", targetMessageID: "msg-4", isOutgoing: true)
        )

        let retractLegacy = Stanza("message", ["from": "bob@example.org/phone", "to": "alice@example.org", "type": "chat"], children: [
            Stanza("apply-to", ["xmlns": "urn:xmpp:fasten:0", "id": "msg-5"], children: [
                Stanza("retract", ["xmlns": "urn:xmpp:message-retract:0"]),
            ]),
        ])
        XCTAssertEqual(
            XMPPSession.parseRetraction(retractLegacy, ourBareJID: "alice@example.org"),
            RetractionEvent(jid: "bob@example.org", targetMessageID: "msg-5", isOutgoing: false)
        )
    }

    func testBuildArchiveQuerySupportsBeforeAfterAndDefaultMostRecent() {
        let recent = XMPPSession.buildArchiveQuery(queryID: "q-recent", limit: 50)
        let recentRSM = recent.child("set", xmlns: "http://jabber.org/protocol/rsm")
        XCTAssertEqual(recentRSM?.childText("max"), "50")
        XCTAssertNotNil(recentRSM?.child("before"))
        XCTAssertNil(recentRSM?.child("after"))

        let backward = XMPPSession.buildArchiveQuery(queryID: "q-back", jid: "bob@example.org", before: "id-10", limit: 25)
        let backwardRSM = backward.child("set", xmlns: "http://jabber.org/protocol/rsm")
        XCTAssertEqual(backwardRSM?.childText("before"), "id-10")
        XCTAssertNil(backwardRSM?.child("after"))

        let forward = XMPPSession.buildArchiveQuery(queryID: "q-fwd", jid: "bob@example.org", after: "id-99", limit: 25)
        let forwardRSM = forward.child("set", xmlns: "http://jabber.org/protocol/rsm")
        XCTAssertEqual(forwardRSM?.childText("after"), "id-99")
        XCTAssertNil(forwardRSM?.child("before"))

        // Case-insensitive bare JID verification on outer MAM result `from`.
        let mixedCaseResult = Stanza("message", ["from": "Alice@Example.ORG"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q-1", "id": "arch-20"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [
                    Stanza("delay", ["xmlns": "urn:xmpp:delay", "stamp": "2026-12-18T12:00:00Z"]),
                    Stanza("message", ["from": "bob@example.org/phone", "to": "alice@example.org", "id": "m20", "type": "chat"], children: [
                        Stanza("body", text: "Hello from MAM"),
                    ]),
                ]),
            ]),
        ])
        let unwrapped = XMPPSession.unwrapMAMResult(mixedCaseResult, ourBareJID: "alice@example.org")
        XCTAssertEqual(unwrapped?.queryID, "q-1")
    }

    func testStartContinuesToCarbonsAndPresenceOnRosterServiceUnavailable() async throws {
        let session = XMPPSession()
        let events = await session.events
        let lock = NSLock()
        var sentStanzas: [Stanza] = []
        var sawRosterEmpty = false

        let observer = Task {
            for await event in events {
                if case .rosterLoaded = event {
                    lock.withLock { sawRosterEmpty = true }
                }
            }
        }
        defer { observer.cancel() }

        await session.testSetSendObserver { stanza in
            lock.withLock { sentStanzas.append(stanza) }
            if stanza.name == "iq", stanza.child("query", xmlns: "jabber:iq:roster") != nil, let id = stanza.id {
                let errorReply = Stanza("iq", ["type": "error", "id": id], children: [
                    Stanza("error", ["type": "cancel"], children: [
                        Stanza("service-unavailable", ["xmlns": "urn:ietf:params:xml:ns:xmpp-stanzas"]),
                    ]),
                ])
                Task { await session.testDeliverIQReply(errorReply) }
            } else if stanza.name == "iq", stanza.child("enable", xmlns: "urn:xmpp:carbons:2") != nil, let id = stanza.id {
                let okReply = Stanza("iq", ["type": "result", "id": id])
                Task { await session.testDeliverIQReply(okReply) }
            }
        }

        try await session.start()
        try await Task.sleep(nanoseconds: 30_000_000)

        let sent = lock.withLock { sentStanzas }
        XCTAssertEqual(sent.count, 3)
        // RFC 6121 §2.1.3: roster get omits `to`.
        XCTAssertEqual(sent[0].name, "iq")
        XCTAssertNil(sent[0]["to"])
        XCTAssertNotNil(sent[0].child("query", xmlns: "jabber:iq:roster"))
        // Still enables carbons and sends initial presence despite roster error, without wiping cached contacts.
        XCTAssertNotNil(sent[1].child("enable", xmlns: "urn:xmpp:carbons:2"))
        XCTAssertEqual(sent[2].name, "presence")
        XCTAssertFalse(lock.withLock { sawRosterEmpty })
    }

    func testStartThrowsOnConnectionLossDuringRosterGetWithoutSendingPresence() async {
        let session = XMPPSession()
        let events = await session.events
        let lock = NSLock()
        var sentStanzas: [Stanza] = []
        var sawRosterEvent = false

        let observer = Task {
            for await event in events {
                if case .rosterLoaded = event {
                    lock.withLock { sawRosterEvent = true }
                }
            }
        }
        defer { observer.cancel() }

        await session.testSetSendObserver { stanza in
            lock.withLock { sentStanzas.append(stanza) }
            if stanza.name == "iq", stanza.child("query", xmlns: "jabber:iq:roster") != nil {
                Task { await session.simulateConnectionLoss() }
            } else if stanza.name == "iq", stanza.child("enable", xmlns: "urn:xmpp:carbons:2") != nil, let id = stanza.id {
                // Reply immediately so any regression fails fast instead of hanging.
                let okReply = Stanza("iq", ["type": "result", "id": id])
                Task { await session.testDeliverIQReply(okReply) }
            }
        }

        do {
            try await session.start()
            XCTFail("Expected start() to throw on connection loss during roster get")
        } catch {
            // Expected transport failure; must not hang or proceed to carbons/presence.
        }
        try? await Task.sleep(nanoseconds: 30_000_000)

        let sent = lock.withLock { sentStanzas }
        XCTAssertEqual(sent.count, 1)
        XCTAssertFalse(lock.withLock { sawRosterEvent })
    }

    func testMAMUnwrapAcceptsHeadlineTypeMessages() {
        let headlineResult = Stanza("message", ["from": "alice@example.org"], children: [
            Stanza("result", ["xmlns": "urn:xmpp:mam:2", "queryid": "q-hl", "id": "arch-hl-1"], children: [
                Stanza("forwarded", ["xmlns": "urn:xmpp:forward:0"], children: [
                    Stanza("delay", ["xmlns": "urn:xmpp:delay", "stamp": "2026-12-18T20:00:00Z"]),
                    Stanza("message", ["from": "bot@example.org/relay", "to": "alice@example.org", "id": "hl-1", "type": "headline"], children: [
                        Stanza("body", text: "Archived headline message"),
                    ]),
                ]),
            ]),
        ])
        let unwrapped = XMPPSession.unwrapMAMResult(headlineResult, ourBareJID: "alice@example.org")
        XCTAssertEqual(unwrapped?.queryID, "q-hl")
        if case let .message(msg) = unwrapped?.entry {
            XCTAssertEqual(msg.counterpart, "bot@example.org")
            XCTAssertEqual(msg.body, "Archived headline message")
            XCTAssertEqual(msg.stanzaID, "arch-hl-1")
            XCTAssertFalse(msg.isOutgoing)
        } else {
            XCTFail("Expected headline MAM result to unwrap as a message")
        }
    }
}
