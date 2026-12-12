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

import CryptoKit
import Foundation

/// A per-device sign-in token from the server (XEP-0484, FAST).
///
/// What a device keeps instead of a password: the server issued it to this
/// installation alone (it is bound to the SASL2 user-agent id), rotates it,
/// and forgets it when the device signs out. Losing one costs a sign-in, not
/// an account.
public struct FASTToken: Codable, Equatable, Sendable {
    public let token: String
    public let mechanism: String
    public let expiry: Date?

    public init(token: String, mechanism: String, expiry: Date?) {
        self.token = token
        self.mechanism = mechanism
        self.expiry = expiry
    }
}

/// Where a client keeps its FAST tokens between launches, by bare JID.
///
/// A token is a credential: it belongs in the Keychain with an accessibility
/// class that keeps it out of backups (`…ThisDeviceOnly`), as XEP-0484
/// requires, and never in UserDefaults. How a device stores secrets is the
/// caller's policy, which is why this is a protocol, as `OMEMOKeyStore` is.
public protocol FASTTokenStore: AnyObject {
    func loadFASTToken(for account: String) -> FASTToken?
    func saveFASTToken(_ token: FASTToken, for account: String)
    func deleteFASTToken(for account: String)
}

/// One token for the length of one invalidation, so the caller's store can be
/// emptied before the server is asked.
final class MemoryFASTStore: FASTTokenStore {
    private var tokens: [String: FASTToken]

    init(_ token: FASTToken, for account: String) {
        tokens = [account: token]
    }

    func loadFASTToken(for account: String) -> FASTToken? { tokens[account] }
    func saveFASTToken(_ token: FASTToken, for account: String) { tokens[account] = token }
    func deleteFASTToken(for account: String) { tokens[account] = nil }
}

/// The SASL2 `<user-agent/>` (XEP-0388). `id` identifies this installation to
/// the server and must stay the same across launches: FAST tokens are bound
/// to it, so a new id is a new device with no token.
public struct UserAgent: Sendable {
    public let id: UUID
    public let software: String
    public let device: String?

    public init(id: UUID, software: String, device: String? = nil) {
        self.id = id
        self.software = software
        self.device = device
    }
}

/// The HT SASL mechanisms (draft-ietf-kitten-sasl-ht) as FAST uses them.
///
/// Only `HT-SHA-256-NONE`, the variant without channel binding: CFStream does
/// not expose the TLS exporter or the server's end-point certificate hash
/// that the `-EXPR` and `-ENDP` variants bind to. TLS still protects the
/// exchange; what channel binding would add is protection against a peer
/// that already holds a certificate this device trusts.
enum HT {
    static let sha256None = "HT-SHA-256-NONE"
    static let supported = [sha256None]

    /// `authcid NUL HMAC-SHA-256(token, "Initiator")`.
    ///
    /// The authcid is the localpart case-mapped, as in `JID.bare`, the key
    /// the token is kept under. A server looks the token up under the name it
    /// is sent (ejabberd does not case-map it), so "Juliet" would be refused
    /// with `not-authorized` for a token issued to "juliet", and that
    /// refusal costs the device its token.
    static func initialResponse(username: String, token: String) -> Data {
        var data = Data(username.lowercased().utf8)
        data.append(0)
        data.append(hmac(token, "Initiator"))
        return data
    }

    /// What the server must send back as additional data, proving it holds
    /// the token too. A server that cannot is not the one that issued it.
    static func expectedServerData(token: String) -> Data {
        hmac(token, "Responder")
    }

    private static func hmac(_ token: String, _ label: String) -> Data {
        let key = SymmetricKey(data: Data(token.utf8))
        return Data(HMAC<SHA256>.authenticationCode(for: Data(label.utf8), using: key))
    }
}
