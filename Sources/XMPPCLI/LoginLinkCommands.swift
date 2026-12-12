//
// SwiftXMPP — an XMPP client core written from the specifications.
// Copyright (C) 2026 Simcast Inc. AGPL-3.0.
//
// Login Links commands for the harness, so the flow can be run against a
// server and another implementation from a script:
//
//   xmpp-cli login-link --yes '<xmpp:…?login;token=…>'   sign in once with a link
//   xmpp-cli fast <jid>          sign in with this device's FAST token
//   xmpp-cli create-link <jid>   print a fresh login link (FAST token or XMPP_PASSWORD)
//   xmpp-cli sign-out <jid>      invalidate the FAST token and delete it
//
// Environment:
//   XMPP_CONNECT_HOST, XMPP_CONNECT_PORT   where to connect (default: the JID's domain, 5222)
//   XMPP_CA        a CA certificate to trust, PEM or DER (the name checked is still the JID's domain)
//   XMPP_STATE     state file with this device's user-agent id and FAST tokens
//                  (default ./xmpp-cli-state.json, created 0600)
//   XMPP_PASSWORD  for create-link when there is no FAST token
//
// Tokens and passwords are never printed.
//

import Foundation
import SwiftXMPP

/// FAST tokens and the user-agent id in one 0600 JSON file. A harness
/// convenience: an app keeps tokens in the Keychain.
final class FileFASTStore: FASTTokenStore {
    private struct State: Codable {
        var userAgentID: UUID
        var tokens: [String: FASTToken]
    }

    private let url: URL
    private var state: State

    /// Nil when a file is already at `path` and is not a state file this
    /// tool can read: it is left alone rather than replaced.
    init?(path: String) {
        url = URL(fileURLWithPath: path)
        if FileManager.default.fileExists(atPath: url.path) {
            guard let data = try? Data(contentsOf: url),
                  let saved = try? JSONDecoder().decode(State.self, from: data) else { return nil }
            state = saved
        } else {
            state = State(userAgentID: UUID(), tokens: [:])
            write()
        }
    }

    var userAgentID: UUID { state.userAgentID }

    func loadFASTToken(for account: String) -> FASTToken? { state.tokens[account] }

    func saveFASTToken(_ token: FASTToken, for account: String) {
        state.tokens[account] = token
        write()
    }

    func deleteFASTToken(for account: String) {
        state.tokens[account] = nil
        write()
    }

    private func write() {
        guard let data = try? JSONEncoder().encode(state) else { return }
        FileManager.default.createFile(atPath: url.path, contents: data, attributes: [.posixPermissions: 0o600])
    }
}

enum LoginLinkCommands {
    static let names: Set<String> = ["login-link", "fast", "create-link", "sign-out"]

    private static func env(_ key: String) -> String? {
        ProcessInfo.processInfo.environment[key].flatMap { $0.isEmpty ? nil : $0 }
    }

    private static func say(_ line: String) {
        FileHandle.standardError.write(Data((line + "\n").utf8))
    }

    /// DER bytes of the CA in `XMPP_CA`, PEM or DER.
    private static func trustedCertificates() -> [Data] {
        guard let path = env("XMPP_CA"), let data = FileManager.default.contents(atPath: path) else { return [] }
        if let text = String(data: data, encoding: .utf8), text.contains("-----BEGIN CERTIFICATE-----") {
            return text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst().compactMap { block in
                let body = block.components(separatedBy: "-----END CERTIFICATE-----").first ?? ""
                return Data(base64Encoded: body.filter { !$0.isWhitespace })
            }
        }
        return [data]
    }

    /// A bare JID argument. A full JID (with a resource, as `SIGNED_IN`
    /// prints) is refused rather than read as a domain containing "/".
    private static func account(_ raw: String) -> JID? {
        guard !raw.contains("/"), !raw.contains(where: \.isWhitespace),
              raw.filter({ $0 == "@" }).count == 1 else { return nil }
        return JID(raw)
    }

    static func run(_ arguments: [String]) async -> Int32 {
        let statePath = env("XMPP_STATE") ?? "xmpp-cli-state.json"
        guard let store = FileFASTStore(path: statePath) else {
            say("ERROR \(statePath) exists but is not an xmpp-cli state file; it was left untouched")
            return 2
        }
        let agent = UserAgent(id: store.userAgentID, software: "xmpp-cli", device: ProcessInfo.processInfo.hostName)
        let host = env("XMPP_CONNECT_HOST")
        let port: Int
        if let raw = env("XMPP_CONNECT_PORT") {
            guard let parsed = Int(raw) else { say("ERROR XMPP_CONNECT_PORT is not a number"); return 2 }
            port = parsed
        } else {
            port = 5222
        }
        let anchors = trustedCertificates()

        func connect(_ jid: JID, _ credential: Credential?) async throws -> XMPPSession {
            let session = XMPPSession()
            _ = try await session.connect(
                jid: jid, credential: credential, connectHost: host, connectPort: port,
                trustedCertificates: anchors, fastStore: store, userAgent: agent
            )
            return session
        }

        do {
            switch arguments.first {
            case "login-link":
                guard let raw = arguments.dropFirst().first(where: { $0 != "--yes" }) else {
                    say("usage: xmpp-cli login-link --yes '<xmpp:…?login;token=…>'"); return 2
                }
                let link = try LoginLink(parsing: raw)
                // The confirmation every client owes its user before using a
                // link. Here it is the --yes flag, given after reading this line.
                say("CONFIRM sign in as \(link.jid) (server \(link.jid.domain))")
                if link.token == nil { say("WARNING this link contains the account password") }
                guard arguments.contains("--yes") else {
                    say("not confirmed: run again with --yes to sign in as \(link.jid)"); return 3
                }
                let session = try await connect(link.jid, link.credential)
                let bound = await session.boundJID ?? "?"
                say("SIGNED_IN \(bound)")
                say(store.loadFASTToken(for: link.jid.bare) != nil ? "FAST_TOKEN saved" : "FAST_TOKEN none")
                await session.disconnect()

            case "fast":
                guard arguments.count == 2, let jid = account(arguments[1]) else { say("usage: xmpp-cli fast <jid>"); return 2 }
                guard store.loadFASTToken(for: jid.bare) != nil else { say("no FAST token for \(jid)"); return 4 }
                let session = try await connect(jid, nil)
                let bound = await session.boundJID ?? "?"
                say("SIGNED_IN \(bound) via FAST")
                await session.disconnect()

            case "create-link":
                guard arguments.count == 2, let jid = account(arguments[1]) else { say("usage: xmpp-cli create-link <jid>"); return 2 }
                let credential: Credential? = store.loadFASTToken(for: jid.bare) == nil
                    ? env("XMPP_PASSWORD").map(Credential.password) : nil
                let session = try await connect(jid, credential)
                let (link, expires) = try await session.createLoginLink()
                say("LINK_EXPIRES \(ISO8601DateFormatter().string(from: expires))")
                print(link) // stdout, for the script that shows or uses it
                await session.disconnect()

            case "sign-out":
                guard arguments.count == 2, let jid = account(arguments[1]) else { say("usage: xmpp-cli sign-out <jid>"); return 2 }
                // Said plainly rather than reported as a sign-out that never
                // reached the server.
                guard store.loadFASTToken(for: jid.bare) != nil else { say("no FAST token for \(jid)"); return 4 }
                try await XMPPSession.invalidateFASTToken(
                    for: jid, store: store, userAgent: agent, connectHost: host, connectPort: port,
                    trustedCertificates: anchors
                )
                say("SIGNED_OUT \(jid) (FAST token invalidated and deleted)")

            default:
                say("unknown command"); return 2
            }
            return 0
        } catch {
            say("ERROR \(error.localizedDescription)")
            return 1
        }
    }
}
