//
// SwiftXMPP — an XMPP client core written from the specifications.
// Copyright (C) 2026 Baseco.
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

/// SASL2 (XEP-0388) with Bind 2 (XEP-0386) and FAST (XEP-0484): the elements
/// on the wire, kept apart from the session so they can be tested without one.
///
/// SASL2 matters here for one reason above the others: it lets a single
/// exchange both authenticate and hand the device its own long-lived token.
/// That is what turns a one-time login link into a signed-in device without
/// the device ever holding the account's password.
enum SASL2 {
    static let namespace = "urn:xmpp:sasl:2"
    static let bindNamespace = "urn:xmpp:bind:0"
    static let fastNamespace = "urn:xmpp:fast:0"

    /// What the server offered in `<authentication xmlns='urn:xmpp:sasl:2'>`.
    struct Offer: Equatable {
        var mechanisms: [String]
        var fastMechanisms: [String]
        var bind2: Bool
        var inlineStreamManagement: Bool

        /// Nil when the server does not offer SASL2 on this stream. Servers
        /// may offer it only when the stream header names the account in
        /// `from`, so absence on a stream without one says little.
        init?(features: Stanza?) {
            guard let auth = features?.children.first(where: {
                $0.name == "authentication" && $0.xmlns == SASL2.namespace
            }) else { return nil }
            mechanisms = auth.childrenNamed("mechanism").map(\.text)
            let inline = auth.child("inline")
            fastMechanisms = inline?.child("fast", xmlns: SASL2.fastNamespace)?
                .childrenNamed("mechanism").map(\.text) ?? []
            bind2 = inline?.child("bind", xmlns: SASL2.bindNamespace) != nil
            inlineStreamManagement = inline?.child("sm", xmlns: StreamManagement.namespace) != nil
        }
    }

    /// Whether an exchange presents a FAST token, and to what end.
    enum FASTUse {
        case signIn
        /// Sign in one last time and have the server forget the token.
        case invalidate
    }

    /// The `<authenticate/>` element.
    static func authenticate(
        mechanism: String,
        initialResponse: Data?,
        userAgent: UserAgent,
        bindTag: String?,
        requestFASTToken: String?,
        fast: FASTUse? = nil
    ) -> Stanza {
        var children: [Stanza] = []
        if let initialResponse {
            // An empty response is "=" in SASL2 as in RFC 6120, distinct from
            // no initial response at all.
            let text = initialResponse.isEmpty ? "=" : initialResponse.base64EncodedString()
            children.append(Stanza("initial-response", text: text))
        }
        var agent: [Stanza] = [Stanza("software", text: userAgent.software)]
        if let device = userAgent.device { agent.append(Stanza("device", text: device)) }
        children.append(Stanza("user-agent", ["id": userAgent.id.uuidString.lowercased()], children: agent))
        if let bindTag {
            children.append(Stanza("bind", ["xmlns": bindNamespace], children: [Stanza("tag", text: bindTag)]))
        }
        if let requestFASTToken {
            children.append(Stanza("request-token", ["xmlns": fastNamespace, "mechanism": requestFASTToken]))
        }
        if let fast {
            var attrs = ["xmlns": fastNamespace]
            if fast == .invalidate { attrs["invalidate"] = "true" }
            children.append(Stanza("fast", attrs))
        }
        return Stanza("authenticate", ["xmlns": namespace, "mechanism": mechanism], children: children)
    }

    static func response(_ data: Data) -> Stanza {
        Stanza("response", ["xmlns": namespace], text: data.isEmpty ? "=" : data.base64EncodedString())
    }

    /// The decoded `<success/>`.
    struct Success {
        var authorizationIdentifier: String?
        var additionalData: Data?
        var fastToken: FASTToken?
        var bound: Bool

        init(_ element: Stanza, fastMechanism: String?) {
            authorizationIdentifier = element.childText("authorization-identifier")
            additionalData = element.child("additional-data").flatMap { decode($0.text) }
            bound = element.child("bound", xmlns: SASL2.bindNamespace) != nil
            if let token = element.child("token", xmlns: SASL2.fastNamespace),
               let value = token["token"], !value.isEmpty {
                fastToken = FASTToken(
                    token: value,
                    mechanism: fastMechanism ?? HT.sha256None,
                    expiry: token["expiry"].flatMap { ISO8601DateFormatter().date(from: $0) }
                )
            }
        }
    }

    /// The condition of a `<failure/>`: the first child in the SASL
    /// namespace, e.g. `not-authorized`.
    static func failureCondition(_ element: Stanza) -> String {
        element.children.first { $0.xmlns == XMPPSession.Namespace.sasl }?.name
            ?? element.children.first { $0.name != "text" }?.name
            ?? "failure"
    }

    static func decode(_ text: String) -> Data? {
        if text.isEmpty { return Data() }
        if text == "=" { return Data() }
        return Data(base64Encoded: text)
    }
}
