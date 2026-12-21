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
// for more details. You should have received a copy of it in the LICENSE file.
//

import XCTest
@testable import SwiftXMPP

final class LoginLinkParsingTests: XCTestCase {
    func testTokenLink() throws {
        let link = try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=EXAMPLE-LOGIN-TOKEN")
        XCTAssertEqual(link.jid.bare, "juliet@capulet.lit")
        XCTAssertEqual(link.token, "EXAMPLE-LOGIN-TOKEN")
        XCTAssertNil(link.password)
        guard case .loginToken = link.credential else { return XCTFail("expected a login token") }
    }

    /// The whole point of the no-host rule: whoever made the code must not be
    /// able to choose the server this device talks to.
    func testConnectionDetailsAreNeverTaken() throws {
        let link = try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=abc;host=evil.example;port=443;pin=00ff")
        XCTAssertEqual(link.jid.domain, "capulet.lit")
        XCTAssertEqual(link.token, "abc")
    }

    func testPercentDecodingAndCase() throws {
        let link = try LoginLink(parsing: "  XMPP:j%C3%BCliet@Capulet.LIT?login;token=abc\n")
        XCTAssertEqual(link.jid.local, "jüliet")
        XCTAssertEqual(link.jid.domain, "capulet.lit")
        // The localpart is the name sent to the server: case-mapped too.
        XCTAssertEqual(try LoginLink(parsing: "xmpp:J%C3%9Cliet@capulet.lit?login;token=abc").jid.local, "jüliet")
    }

    /// FAST tokens are kept under `bare`, so it must not depend on case.
    func testBareIsTheCanonicalAccount() throws {
        XCTAssertEqual(try XCTUnwrap(JID("Juliet@Capulet.LIT")).bare, "juliet@capulet.lit")
        XCTAssertEqual(try XCTUnwrap(JID("Juliet@Capulet.LIT")).bare, try XCTUnwrap(JID("juliet@capulet.lit")).bare)
        // A final dot is not part of the domain (RFC 7622 §3.2).
        XCTAssertEqual(try XCTUnwrap(JID("juliet@capulet.lit.")).bare, "juliet@capulet.lit")
    }

    /// A link's domain loses its final dot, and a domain that is only a dot
    /// is no account.
    func testFinalDotInALinkDomain() throws {
        let link = try LoginLink(parsing: "xmpp:juliet@capulet.lit.?login;token=abc")
        XCTAssertEqual(link.jid.domain, "capulet.lit")
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:juliet@.?login;token=abc"))
    }

    /// Existing practice carries the real password. Accepted, flagged, and
    /// never preferred over a token.
    func testPasswordKey() throws {
        let password = try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;password=r0meo")
        XCTAssertNil(password.token)
        XCTAssertEqual(password.password, "r0meo")
        let both = try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;password=r0meo;token=abc")
        XCTAssertEqual(both.token, "abc")
        XCTAssertNil(both.password)
    }

    func testARepeatedKeyIsRejected() {
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=first;token=second")) {
            XCTAssertEqual($0 as? LoginLink.ParseError, .repeatedKey("token"))
        }
        // Repeated after percent-decoding counts too.
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=a;t%6Fken=b"))
        // An ignored key repeated is still a malformed link.
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=a;host=x;host=y"))
    }

    /// Decoding must not move the account: an encoded `@` or `/` would split
    /// the JID somewhere else, and with it name another server.
    func testDecodedPartsMustBeAJID() {
        for link in [
            "xmpp:juliet%40evil.example@capulet.lit?login;token=a",
            "xmpp:juliet%2Fbalcony@capulet.lit?login;token=a",
            "xmpp:jul%20iet@capulet.lit?login;token=a",
            "xmpp:jul%00iet@capulet.lit?login;token=a",
            "xmpp:jul%3Ciet@capulet.lit?login;token=a",
            "xmpp:juliet@capulet.lit%40evil.example?login;token=a",
            "xmpp:juliet@evil.example%2Fcapulet.lit?login;token=a",
            "xmpp:juliet@capulet.lit%0A?login;token=a",
        ] {
            XCTAssertThrowsError(try LoginLink(parsing: link), link) {
                XCTAssertEqual($0 as? LoginLink.ParseError, .noAccount, link)
            }
        }
        // Characters a localpart may hold still pass.
        XCTAssertEqual(try LoginLink(parsing: "xmpp:juliet.c+1@capulet.lit?login;token=a").jid.local, "juliet.c+1")
    }

    func testResourceFragmentAndAuthorityAreIgnored() throws {
        XCTAssertEqual(try LoginLink(parsing: "xmpp:juliet@capulet.lit/balcony?login;token=a").jid.bare, "juliet@capulet.lit")
        XCTAssertEqual(try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=a#frag").token, "a")
        XCTAssertEqual(try LoginLink(parsing: "xmpp://romeo@montague.lit/juliet@capulet.lit?login;token=a").jid.bare, "juliet@capulet.lit")
    }

    func testWhatIsNotALoginLink() {
        XCTAssertThrowsError(try LoginLink(parsing: "https://capulet.lit/?login;token=a")) {
            XCTAssertEqual($0 as? LoginLink.ParseError, .notAnXMPPURI)
        }
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:capulet.lit?login;token=a")) {
            XCTAssertEqual($0 as? LoginLink.ParseError, .noAccount)
        }
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:juliet@capulet.lit?join;token=a")) {
            XCTAssertEqual($0 as? LoginLink.ParseError, .notALoginLink)
        }
        XCTAssertThrowsError(try LoginLink(parsing: "xmpp:juliet@capulet.lit?login;token=")) {
            XCTAssertEqual($0 as? LoginLink.ParseError, .noCredential)
        }
    }
}

final class LoginTokenMechanismTests: XCTestCase {
    /// A one-time token has no SCRAM form on the server and is not an OAuth
    /// token either: PLAIN or nothing.
    func testLoginTokenUsesPlainOnly() {
        XCTAssertEqual(Mechanism.choose(for: .loginToken("t"), from: ["SCRAM-SHA-256", "PLAIN"]), .plain)
        XCTAssertNil(Mechanism.choose(for: .loginToken("t"), from: ["SCRAM-SHA-256", "OAUTHBEARER"]))
    }

    func testPlainInitialResponse() {
        let jid = JID("juliet@capulet.lit")!
        XCTAssertEqual(
            Mechanism.initialResponse(.plain, credential: .loginToken("one-time"), jid: jid)?.base64EncodedString(),
            "AGp1bGlldABvbmUtdGltZQ=="
        )
    }

    /// The bug this replaces: a password on a PLAIN-only server was routed to
    /// the bearer-token path and refused there.
    func testPasswordCanUsePlainWhenNothingElseIsOffered() {
        let jid = JID("juliet@capulet.lit")!
        XCTAssertEqual(Mechanism.choose(for: .password("p"), from: ["PLAIN"]), .plain)
        XCTAssertNotNil(Mechanism.initialResponse(.plain, credential: .password("p"), jid: jid))
        XCTAssertNil(Mechanism.initialResponse(.plain, credential: .token("t"), jid: jid))
    }

    func testLoginTokenIsNeverReused() {
        XCTAssertFalse(Credential.loginToken("t").isReusable)
        XCTAssertTrue(Credential.password("p").isReusable)
    }
}

final class FASTTests: XCTestCase {
    private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    /// draft-ietf-kitten-sasl-ht, as ejabberd implements HT-SHA-256-NONE:
    /// authcid NUL HMAC(token, "Initiator"); the server answers with
    /// HMAC(token, "Responder").
    func testHTVectors() {
        let initial = HT.initialResponse(username: "juliet", token: "s3cr3t-fast-token")
        XCTAssertEqual(initial.prefix(7), Data("juliet".utf8) + Data([0]))
        XCTAssertEqual(hex(initial.dropFirst(7)), "ee19d5cd621f2ea88e7c4d31a1802d05b2c60d5e495ac631422457cdcf9d42cd")
        XCTAssertEqual(hex(HT.expectedServerData(token: "s3cr3t-fast-token")),
                       "5ff8fded1530dee611bcb0f8fb0c2888c13923966502cb3e5eeb148de5ac8e64")
    }

    /// The token is kept under the case-mapped account, and a server refuses
    /// it under any other spelling: an address typed as "Juliet" must be
    /// sent as "juliet".
    func testTheAuthcidIsCaseMapped() {
        XCTAssertEqual(HT.initialResponse(username: "Juliet", token: "t"), HT.initialResponse(username: "juliet", token: "t"))
    }
}

private struct NoElement: Error {}

final class SASL2Tests: XCTestCase {
    private func parse(_ xml: String) throws -> Stanza {
        var parser = StreamParser()
        let events = try parser.feed(Data(("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>" + xml).utf8))
        for case let .element(element) in events { return element }
        throw NoElement()
    }

    /// Stream features as ejabberd 26.09 sends them to a stream that names
    /// its account in `from`.
    func testOfferFromRealFeatures() throws {
        let features = try parse("""
        <stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism>\
        <mechanism>SCRAM-SHA-256</mechanism></mechanisms><authentication xmlns='urn:xmpp:sasl:2'>\
        <mechanism>PLAIN</mechanism><mechanism>SCRAM-SHA-256</mechanism><mechanism>SCRAM-SHA-1</mechanism>\
        <inline><bind xmlns='urn:xmpp:bind:0'><inline><feature var='urn:xmpp:sm:3'/></inline></bind>\
        <sm xmlns='urn:xmpp:sm:3'/><fast xmlns='urn:xmpp:fast:0'><mechanism>HT-SHA-256-NONE</mechanism>\
        <mechanism>HT-SHA-256-EXPR</mechanism></fast></inline></authentication></stream:features>
        """)
        let offer = try XCTUnwrap(SASL2.Offer(features: features))
        XCTAssertEqual(offer.mechanisms, ["PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-1"])
        XCTAssertEqual(offer.fastMechanisms, ["HT-SHA-256-NONE", "HT-SHA-256-EXPR"])
    }

    func testNoOfferWithoutSASL2() throws {
        let features = try parse("<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
        XCTAssertNil(SASL2.Offer(features: features))
    }

    func testAuthenticateWithTokenRequest() {
        let agent = UserAgent(id: UUID(uuidString: "D4565FA7-4D72-4749-B3D3-740EDBF87770")!, software: "Demo", device: "Tablet")
        let element = SASL2.authenticate(
            mechanism: "PLAIN", initialResponse: Data("\u{0}juliet\u{0}one-time".utf8),
            userAgent: agent, requestFASTToken: "HT-SHA-256-NONE"
        )
        XCTAssertEqual(element.xmlns, "urn:xmpp:sasl:2")
        XCTAssertEqual(element["mechanism"], "PLAIN")
        XCTAssertEqual(element.childText("initial-response"), "AGp1bGlldABvbmUtdGltZQ==")
        XCTAssertEqual(element.child("user-agent")?["id"], "d4565fa7-4d72-4749-b3d3-740edbf87770")
        // No Bind 2 request: see SASL2's documentation.
        XCTAssertNil(element.child("bind", xmlns: "urn:xmpp:bind:0"))
        XCTAssertEqual(element.child("request-token", xmlns: "urn:xmpp:fast:0")?["mechanism"], "HT-SHA-256-NONE")
        XCTAssertNil(element.child("fast", xmlns: "urn:xmpp:fast:0"))
    }

    func testInvalidateMarksTheFastElement() {
        let agent = UserAgent(id: UUID(), software: "Demo")
        let element = SASL2.authenticate(
            mechanism: "HT-SHA-256-NONE", initialResponse: Data([1]), userAgent: agent,
            requestFASTToken: nil, fast: .invalidate
        )
        XCTAssertEqual(element.child("fast", xmlns: "urn:xmpp:fast:0")?["invalidate"], "true")
        XCTAssertNil(element.child("bind", xmlns: "urn:xmpp:bind:0"))
    }

    /// The success element as ejabberd 26.09 sends it, token value replaced.
    func testSuccessWithFastToken() throws {
        let element = try parse("""
        <success xmlns='urn:xmpp:sasl:2'><token xmlns='urn:xmpp:fast:0' token='EXAMPLE' expiry='2027-01-04T09:37:51Z'/>\
        <bound xmlns='urn:xmpp:bind:0'/><additional-data/>\
        <authorization-identifier>alice@login-link.test/e2e.+eIZUtSfy0</authorization-identifier></success>
        """)
        let success = SASL2.Success(element, fastMechanism: "HT-SHA-256-NONE")
        XCTAssertEqual(success.authorizationIdentifier, "alice@login-link.test/e2e.+eIZUtSfy0")
        XCTAssertEqual(success.additionalData, Data())
        XCTAssertEqual(success.fastToken?.token, "EXAMPLE")
        XCTAssertEqual(success.fastToken?.mechanism, "HT-SHA-256-NONE")
        XCTAssertEqual(success.fastToken?.expiry, ISO8601DateFormatter().date(from: "2027-01-04T09:37:51Z"))
    }

    /// A FAST token's expiry may carry fractional seconds, of any length.
    func testFASTTokenExpiryWithFractionalSeconds() throws {
        let element = try parse("""
        <success xmlns='urn:xmpp:sasl:2'><token xmlns='urn:xmpp:fast:0' token='EXAMPLE' expiry='2027-01-04T09:37:51.123456Z'/></success>
        """)
        let success = SASL2.Success(element, fastMechanism: "HT-SHA-256-NONE")
        let expiry = try XCTUnwrap(success.fastToken?.expiry)
        let whole = try XCTUnwrap(XMPPSession.parseDateTime("2027-01-04T09:37:51Z"))
        XCTAssertEqual(expiry.timeIntervalSince(whole), 0.123, accuracy: 0.001)
    }

    /// ejabberd puts <text/> before the condition; the condition is what counts.
    func testFailureCondition() throws {
        let element = try parse("""
        <failure xmlns='urn:xmpp:sasl:2'><text xml:lang='en'>Invalid username or password</text>\
        <not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/></failure>
        """)
        XCTAssertEqual(SASL2.failureCondition(element), "not-authorized")
    }
}

final class FASTSignOutTests: XCTestCase {
    /// Signing out must take the token off the device before the server
    /// answers: a slow or silent server, or an app quit while waiting, must
    /// not leave a credential behind.
    func testTheTokenLeavesTheStoreBeforeTheServerAnswers() async throws {
        let server = try SilentServer()
        defer { server.close() }
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        let store = MemoryFASTStore(FASTToken(token: "t", mechanism: "HT-SHA-256-NONE", expiry: nil), for: jid.bare)
        let finished = Flag()
        let port = server.port
        let signOut = Task {
            defer { finished.set() }
            try? await XMPPSession.invalidateFASTToken(
                for: jid, store: store, userAgent: UserAgent(id: UUID(), software: "test"),
                connectHost: "127.0.0.1", connectPort: port
            )
        }
        defer { signOut.cancel() }
        try await Task.sleep(for: .milliseconds(500))
        XCTAssertFalse(finished.value, "the server never answers, so the sign-out should still be waiting")
        XCTAssertNil(store.loadFASTToken(for: jid.bare))
    }
}

final class LinkExpiryTests: XCTestCase {
    /// XEP-0082 allows fractional seconds; a server that sends them must not
    /// leave the code without an expiry.
    func testExpiryWithAndWithoutFractionalSeconds() throws {
        let whole = try XCTUnwrap(XMPPSession.parseDateTime("2026-12-05T10:05:00Z"))
        let fractional = try XCTUnwrap(XMPPSession.parseDateTime("2026-12-05T10:05:00.250Z"))
        XCTAssertEqual(fractional.timeIntervalSince(whole), 0.25, accuracy: 0.001)
        // Any number of digits, not only three.
        let micro = try XCTUnwrap(XMPPSession.parseDateTime("2026-12-05T10:05:00.250123Z"))
        XCTAssertEqual(micro.timeIntervalSince(whole), 0.25, accuracy: 0.001)
        let tenth = try XCTUnwrap(XMPPSession.parseDateTime("2026-12-05T10:05:00.5Z"))
        XCTAssertEqual(tenth.timeIntervalSince(whole), 0.5, accuracy: 0.001)
        XCTAssertNil(XMPPSession.parseDateTime("soon"))
    }
}

final class LoginTokenUseTests: XCTestCase {
    /// Without a store the device could keep nothing in place of the token,
    /// so the link must not be spent: refused before any connection.
    func testALoginTokenNeedsAFASTStore() async throws {
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        let agent = UserAgent(id: UUID(), software: "test")
        let store = MemoryFASTStore(FASTToken(token: "t", mechanism: "HT-SHA-256-NONE", expiry: nil), for: "nobody@x")
        let cases: [(FASTTokenStore?, UserAgent?)] = [(nil, agent), (store, nil), (nil, nil)]
        for (fastStore, userAgent) in cases {
            do {
                // Port 1 on loopback: if anything were sent, it would fail
                // differently.
                _ = try await XMPPSession().connect(
                    jid: jid, credential: .loginToken("one-time"), connectHost: "127.0.0.1", connectPort: 1,
                    fastStore: fastStore, userAgent: userAgent
                )
                XCTFail("a login token without a store and a user agent should be refused")
            } catch let error as LoginTokenError {
                XCTAssertEqual(error, .needsFASTStore)
            }
        }
    }
}

final class ConnectionSettingsTests: XCTestCase {
    /// A port out of range is refused before any connection, not a crash.
    func testAPortOutOfRangeIsRefused() async throws {
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        for port in [0, -1, 65536, Int.max] {
            do {
                _ = try await XMPPSession().connect(
                    jid: jid, credential: .password("x"), connectHost: "127.0.0.1", connectPort: port
                )
                XCTFail("port \(port) should be refused")
            } catch StreamTransport.Failure.cannotConnect(_, let refused) {
                XCTAssertEqual(refused, port)
            }
        }
    }

    /// A sign-out that cannot connect because of a bad port must leave the
    /// token in the store, so a retry with the right port still reaches the
    /// server.
    func testABadPortDoesNotCostTheTokenOnSignOut() async throws {
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        let store = MemoryFASTStore(FASTToken(token: "t", mechanism: "HT-SHA-256-NONE", expiry: nil), for: jid.bare)
        do {
            try await XMPPSession.invalidateFASTToken(
                for: jid, store: store, userAgent: UserAgent(id: UUID(), software: "test"),
                connectHost: "127.0.0.1", connectPort: 65536
            )
            XCTFail("port 65536 should be refused")
        } catch StreamTransport.Failure.cannotConnect {
            XCTAssertNotNil(store.loadFASTToken(for: jid.bare))
        }
    }

    func testSpentLoginTokenSucceedsWithFASTTokenAndNoSessionJWT() throws {
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        let store = TestFASTStore()
        let expiry = ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600))
        let element = Stanza(
            "success",
            ["xmlns": "urn:xmpp:sasl:2"],
            children: [
                Stanza("token", ["xmlns": "urn:xmpp:fast:0", "token": "fast-tok", "expiry": expiry])
            ]
        )
        let success = SASL2.Success(element, fastMechanism: "HT-SHA-256-NONE")
        let sessionToken = try XMPPSession.processSASL2SuccessTokens(
            success, jid: jid, fastStore: store, spentLoginToken: true
        )
        XCTAssertNil(sessionToken)
        XCTAssertEqual(store.loadFASTToken(for: jid.bare)?.token, "fast-tok")
    }

    func testSpentLoginTokenFailsWithSessionJWTAndNoFASTToken() throws {
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        let store = TestFASTStore()
        let element = Stanza(
            "success",
            ["xmlns": "urn:xmpp:sasl:2", "jwt": "jwt-only-token"]
        )
        let success = SASL2.Success(element, fastMechanism: "HT-SHA-256-NONE")
        XCTAssertThrowsError(try XMPPSession.processSASL2SuccessTokens(
            success, jid: jid, fastStore: store, spentLoginToken: true
        ))
        XCTAssertNil(store.loadFASTToken(for: jid.bare))
    }

    func testSpentLoginTokenCapturesBothFASTAndSessionJWT() throws {
        let jid = try XCTUnwrap(JID("juliet@capulet.lit"))
        let store = TestFASTStore()
        let expiry = ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600))
        let element = Stanza(
            "success",
            ["xmlns": "urn:xmpp:sasl:2", "jwt": "jwt-session-token"],
            children: [
                Stanza("token", ["xmlns": "urn:xmpp:fast:0", "token": "fast-tok", "expiry": expiry])
            ]
        )
        let success = SASL2.Success(element, fastMechanism: "HT-SHA-256-NONE")
        let sessionToken = try XMPPSession.processSASL2SuccessTokens(
            success, jid: jid, fastStore: store, spentLoginToken: true
        )
        XCTAssertEqual(sessionToken, "jwt-session-token")
        XCTAssertEqual(store.loadFASTToken(for: jid.bare)?.token, "fast-tok")
    }
}

private final class TestFASTStore: FASTTokenStore {
    private var tokens: [String: FASTToken] = [:]
    func loadFASTToken(for account: String) -> FASTToken? { tokens[account] }
    func saveFASTToken(_ token: FASTToken, for account: String) { tokens[account] = token }
    func deleteFASTToken(for account: String) { tokens[account] = nil }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var isSet = false
    var value: Bool { lock.withLock { isSet } }
    func set() { lock.withLock { isSet = true } }
}

/// A TCP server on 127.0.0.1 that lets connections in (the kernel completes
/// them into the backlog) and never says a word.
private final class SilentServer {
    let port: Int
    private var fd: Int32

    init() throws {
        let socketFD = socket(AF_INET, SOCK_STREAM, 0)
        guard socketFD >= 0 else { throw POSIXError(.EIO) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let listening = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { generic in
                bind(socketFD, generic, length) == 0 && listen(socketFD, 8) == 0
                    && getsockname(socketFD, generic, &length) == 0
            }
        }
        guard listening else {
            Darwin.close(socketFD)
            throw POSIXError(.EADDRNOTAVAIL)
        }
        fd = socketFD
        port = Int(UInt16(bigEndian: address.sin_port))
    }

    func close() {
        if fd >= 0 { Darwin.close(fd) }
        fd = -1
    }

    deinit { close() }
}
