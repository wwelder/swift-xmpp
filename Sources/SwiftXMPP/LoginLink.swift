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

import Foundation

/// A Login Links URI (`urn:xmpp:login-link:0`):
/// `xmpp:juliet@capulet.lit?login;token=…`, usually read from a QR code.
///
/// A link names an account and carries a one-time credential, and nothing
/// else is taken from it. In particular no host, port or certificate: those
/// would let whoever made the code send this device to a server of their
/// choosing, and the account's own domain already says where to go. A key
/// such as `host=` is therefore not an error, it is simply never read.
///
/// Parsing is not consent. A caller shows `jid` to the user and waits for a
/// yes before connecting; the specification makes that confirmation
/// mandatory, because a code someone else made signs this device in to
/// *their* account.
public struct LoginLink: Equatable, Sendable {
    public static let namespace = "urn:xmpp:login-link:0"
    public static let createCommandNode = "urn:xmpp:login-link:0#create"

    /// The account the link signs in to.
    public let jid: JID
    /// The one-time token, when the link has one.
    public let token: String?
    /// The account's real password. Existing practice in some clients, never
    /// produced by a conforming issuer; a caller that accepts it must say so
    /// to the user before connecting. Ignored when `token` is present.
    public let password: String?

    public enum ParseError: Error, Equatable, LocalizedError {
        case notAnXMPPURI
        case noAccount
        case notALoginLink
        case noCredential
        case repeatedKey(String)

        public var errorDescription: String? {
            switch self {
            case .notAnXMPPURI: "This is not an XMPP link."
            case .noAccount: "This link does not name an account."
            case .notALoginLink: "This XMPP link is not a sign-in link."
            case .noCredential: "This sign-in link carries no token."
            case .repeatedKey: "This sign-in link is malformed."
            }
        }
    }

    /// Characters a localpart never contains (RFC 7622 §3.3.1), plus white
    /// space and controls.
    private static let notInLocalpart = CharacterSet(charactersIn: "\"&'/:<>@")
        .union(.whitespacesAndNewlines).union(.controlCharacters)
    /// Characters that would end or split a domainpart, plus white space and
    /// controls.
    private static let notInDomainpart = CharacterSet(charactersIn: "@/")
        .union(.whitespacesAndNewlines).union(.controlCharacters)

    /// A final dot is not part of a domain (RFC 7622 §3.2): `capulet.lit.`
    /// is `capulet.lit`.
    private static func withoutFinalDot(_ domain: String) -> String {
        domain.hasSuffix(".") ? String(domain.dropLast()) : domain
    }

    /// The credential to connect with, preferring the token.
    public var credential: Credential {
        if let token { return .loginToken(token) }
        return .password(password ?? "")
    }

    public init(jid: JID, token: String?, password: String? = nil) {
        self.jid = jid
        self.token = token
        self.password = token == nil ? password : nil
    }

    /// Parse an `xmpp:` URI (RFC 5122) with querytype `login` (XEP-0147 query
    /// syntax: `?querytype;key=value;key=value`).
    public init(parsing raw: String) throws {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.count > 5, text.prefix(5).lowercased() == "xmpp:" else {
            throw ParseError.notAnXMPPURI
        }
        var rest = String(text.dropFirst(5))
        // An authority (`xmpp://sender@host/…`) names the *sender's* account in
        // RFC 5122, not the target. A login link has none; tolerate and skip it.
        if rest.hasPrefix("//") {
            let afterAuthority = rest.dropFirst(2)
            rest = afterAuthority.firstIndex(of: "/").map { String(afterAuthority[afterAuthority.index(after: $0)...]) } ?? ""
        }
        if let hash = rest.firstIndex(of: "#") { rest = String(rest[..<hash]) }

        let path: Substring
        let query: Substring
        if let mark = rest.firstIndex(of: "?") {
            path = rest[..<mark]
            query = rest[rest.index(after: mark)...]
        } else {
            path = Substring(rest)
            query = ""
        }

        // A bare JID: a resource in the path is dropped, an absent localpart is
        // not an account. Each part is checked after decoding: an encoded `@`
        // or `/` would otherwise move the split and name another server.
        // Both parts are case-mapped (RFC 7622): the localpart goes to the
        // server as the name to sign in with, and ejabberd refuses "Juliet"
        // with a login token minted for "juliet".
        let bare = path.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        guard let at = bare.firstIndex(of: "@"),
              let local = String(bare[..<at]).removingPercentEncoding, !local.isEmpty,
              local.rangeOfCharacter(from: Self.notInLocalpart) == nil,
              let domain = String(bare[bare.index(after: at)...]).removingPercentEncoding, !domain.isEmpty,
              domain.rangeOfCharacter(from: Self.notInDomainpart) == nil,
              let jid = JID("\(local.lowercased())@\(Self.withoutFinalDot(domain).lowercased())") else {
            throw ParseError.noAccount
        }

        let parts = query.split(separator: ";", omittingEmptySubsequences: false)
        guard parts.first.map(String.init) == "login" else { throw ParseError.notALoginLink }
        var keys: [String: String] = [:]
        for pair in parts.dropFirst() where !pair.isEmpty {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let key = kv.first.flatMap({ String($0).removingPercentEncoding }) else { continue }
            let value = kv.count > 1 ? (String(kv[1]).removingPercentEncoding ?? "") : ""
            // A repeated key makes the link invalid (the specification says so),
            // rather than letting one parser read the first value and another
            // the last.
            guard keys[key] == nil else { throw ParseError.repeatedKey(key) }
            keys[key] = value
        }
        let token = keys["token"].flatMap { $0.isEmpty ? nil : $0 }
        let password = keys["password"].flatMap { $0.isEmpty ? nil : $0 }
        guard token != nil || password != nil else { throw ParseError.noCredential }
        self.init(jid: jid, token: token, password: password)
    }
}

/// The result of an ad-hoc command (XEP-0050) that completed.
public struct AdHocResult: Sendable {
    public let node: String
    public let status: String
    public let sessionID: String?
    /// Values of the result form's fields, by `var`.
    public let fields: [String: [String]]

    public func value(_ field: String) -> String? { fields[field]?.first }
}

extension XMPPSession {
    static let commandsNamespace = "http://jabber.org/protocol/commands"

    /// Run an ad-hoc command (XEP-0050) and return its result form. `on` nil
    /// means the account's own server.
    public func executeCommand(node: String, on jid: String? = nil) async throws -> AdHocResult {
        let reply = try await sendIQ(
            type: "set", to: jid ?? serverDomain,
            child: Stanza("command", ["xmlns": Self.commandsNamespace, "node": node, "action": "execute"])
        )
        guard let command = reply.child("command", xmlns: Self.commandsNamespace) else {
            throw Failure.unexpected("the command returned no result")
        }
        var fields: [String: [String]] = [:]
        for form in command.childrenNamed("x", xmlns: Namespace.dataForms) {
            for field in form.childrenNamed("field") {
                guard let name = field["var"] else { continue }
                fields[name] = field.childrenNamed("value").map(\.text)
            }
        }
        return AdHocResult(
            node: command["node"] ?? node, status: command["status"] ?? "",
            sessionID: command["sessionid"], fields: fields
        )
    }

    /// Ask the server for a fresh Login Links URI for this account.
    ///
    /// Show it only to the signed-in user, with its expiry, and replace it
    /// before it lapses; never log it. It is a credential for its lifetime.
    public func createLoginLink() async throws -> (link: String, expires: Date) {
        let result = try await executeCommand(node: LoginLink.createCommandNode)
        guard result.status == "completed",
              result.value("FORM_TYPE") == LoginLink.namespace,
              let link = result.value("uri") else {
            throw Failure.unsupported("login links")
        }
        // The specification requires the expiry, and a code must not be shown
        // past it; without one there is no safe way to show the code.
        guard let expires = result.value("expire").flatMap(Self.parseDateTime) else {
            throw Failure.unexpected("the server gave the code no expiry")
        }
        return (link, expires)
    }

    /// An XEP-0082 DateTime, with or without fractional seconds. XEP-0082
    /// allows any number of digits there; they are cut or padded to the three
    /// the formatter reads.
    static func parseDateTime(_ text: String) -> Date? {
        if let date = ISO8601DateFormatter().date(from: text) { return date }
        guard let range = text.range(of: #"\.[0-9]+"#, options: .regularExpression) else { return nil }
        let millis = String((String(text[range].dropFirst()) + "000").prefix(3))
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: text.replacingCharacters(in: range, with: "." + millis))
    }
}
