// Copyright (C) 2026 Simcast Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

import XCTest
import Network
@testable import SwiftXMPP

final class EventAdmissionTests: XCTestCase {
    func testCoalescedBindReplyOpensAdmissionBeforeFollowingContent() throws {
        var admission = SessionAdmission()
        admission.beginBinding(id: "bind-fixture", account: "alice@example.org")
        var parser = StreamParser()
        let xml = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"
            + "<message><body>Too early</body></message>"
            + "<iq type='result' id='bind-fixture'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@example.org/device</jid></bind></iq>"
            + "<message><body>Valid early delivery</body></message>"
        var bodies: [String] = []
        for event in try parser.feed(Data(xml.utf8)) {
            guard case let .element(stanza) = event else { continue }
            _ = admission.acceptBinding(stanza)
            if admission.authenticated, let body = stanza.childText("body") { bodies.append(body) }
        }
        XCTAssertEqual(bodies, ["Valid early delivery"])
        admission.reset()
        admission.beginBinding(id: "bind-fixture", account: "alice@example.org")
        let wrong = Stanza("iq", ["type": "result", "id": "bind-fixture"], children: [
            Stanza("bind", ["xmlns": "urn:ietf:params:xml:ns:xmpp-bind"], children: [Stanza("jid", text: "other@example.org/device")])
        ])
        XCTAssertNil(admission.acceptBinding(wrong))
        XCTAssertFalse(admission.authenticated)
    }

    func testPlaintextContentBeforeSTARTTLSIsNotDelivered() async throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        let ready = expectation(description: "Local fake server ready")
        listener.stateUpdateHandler = { if case .ready = $0 { ready.fulfill() } }
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                let response = "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.org' version='1.0'>"
                    + "<message from='mallory@example.org' type='chat'><body>Untrusted fixture</body></message>"
                    + "<presence from='mallory@example.org'/>"
                    + "<iq type='set' id='fake-roster'><query xmlns='jabber:iq:roster'><item jid='mallory@example.org'/></query></iq>"
                    + "<stream:features/>"
                connection.send(content: Data(response.utf8), completion: .contentProcessed { _ in
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in connection.cancel() }
                })
            }
        }
        listener.start(queue: .global())
        defer { listener.cancel() }
        await fulfillment(of: [ready], timeout: 3)
        let port = try XCTUnwrap(listener.port)
        let session = XMPPSession()
        let content = expectation(description: "No unauthenticated content event")
        content.isInverted = true
        let events = await session.events
        let observer = Task {
            for await event in events {
                switch event {
                case .message, .presence, .rosterChanged, .rosterLoaded,
                     .chatState, .receipt, .chatMarker, .reaction, .retraction:
                    content.fulfill()
                default: break
                }
            }
        }
        defer { observer.cancel() }
        do {
            _ = try await session.connect(jid: JID("alice@example.org")!, credential: .password("fixture"),
                                          connectHost: "127.0.0.1", connectPort: Int(port.rawValue))
            XCTFail("A server without STARTTLS was accepted")
        } catch XMPPSession.Failure.insecureServer {} catch { XCTFail("Unexpected fixture negotiation failure") }
        await fulfillment(of: [content], timeout: 0.2)
        await session.disconnect()
    }
}
