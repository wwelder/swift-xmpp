// Login Links example app. Copyright (C) 2026 Simcast Inc. AGPL-3.0.

import Foundation
import Observation
import SwiftXMPP
import UIKit

/// The app's state: one account at most, signed in with a login link and
/// kept signed in with the device's own FAST token.
@Observable @MainActor
final class AppModel {
    enum Phase: Equatable {
        case signedOut
        /// A link was read. Nothing connects until the user says yes.
        case confirming(LoginLink)
        case signingIn
        case signedIn(String)
        case failed(String)
    }

    var phase: Phase = .signedOut
    var linkError: String?

    /// The account signed in now.
    private(set) var signedInAccount: String?

    /// The account this device may hold a FAST token for, connected or not:
    /// after a sign-in that failed (offline, say) the token stays, and the
    /// next launch signs in with it. Signing out, or confirming a new link,
    /// deletes that token here first and then invalidates it on the server.
    private(set) var storedAccount: String? = UserDefaults.standard.string(forKey: "account")

    private let store = KeychainFASTStore()
    private var session: XMPPSession?
    private let defaults = UserDefaults.standard

    /// Stable for this installation: the server binds FAST tokens to it.
    private var userAgent: UserAgent {
        let id: UUID
        if let saved = defaults.string(forKey: "installationID").flatMap(UUID.init) {
            id = saved
        } else {
            id = UUID()
            defaults.set(id.uuidString, forKey: "installationID")
        }
        return UserAgent(id: id, software: "LoginLinkDemo", device: UIDevice.current.model)
    }

    // MARK: test server settings (Settings screen)

    private var connectHost: String? {
        defaults.string(forKey: Settings.host).flatMap { $0.isEmpty ? nil : $0 }
    }

    /// 5222 when the field is empty; nil when it holds anything but a port.
    private var connectPort: Int? {
        let text = (defaults.string(forKey: Settings.port) ?? "").trimmingCharacters(in: .whitespaces)
        if text.isEmpty { return 5222 }
        guard let port = Int(text), (1...65535).contains(port) else { return nil }
        return port
    }

    private static let badPort = "The port in Settings is not a number from 1 to 65535."

    /// Extra CA certificates, PEM or base64 DER, pasted in Settings.
    private var trustedCertificates: [Data] {
        let text = defaults.string(forKey: Settings.ca) ?? ""
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst().compactMap { block in
                Data(base64Encoded: (block.components(separatedBy: "-----END CERTIFICATE-----").first ?? "")
                    .filter { !$0.isWhitespace })
            }
        }
        return Data(base64Encoded: text.filter { !$0.isWhitespace }).map { [$0] } ?? []
    }

    // MARK: actions

    /// A link from the camera or the clipboard. Parsed, then shown for
    /// confirmation; never used directly.
    func received(_ text: String) {
        do {
            phase = .confirming(try LoginLink(parsing: text))
            linkError = nil
        } catch {
            linkError = error.localizedDescription
        }
    }

    func cancelConfirmation() {
        phase = signedInAccount.map(Phase.signedIn) ?? .signedOut
    }

    func confirm(_ link: LoginLink) async {
        // Checked before anything is forgotten: with a bad port every step
        // below would fail, and the old account would be gone for nothing.
        guard let port = connectPort else {
            phase = .failed(Self.badPort)
            return
        }
        phase = .signingIn
        // Whatever this device holds for an earlier account goes first,
        // whether that account is connected or not.
        let pending = await forgetLocally()
        // Recorded before connecting: a FAST token can be saved before a
        // later step fails, and Sign out must then still find it.
        remember(link.jid.bare)
        if pending?.jid.bare == link.jid.bare {
            // The same account again: the server hears that the old token is
            // gone before this installation asks it for a new one.
            await tellServer(pending, port: port)
        } else {
            // Another account: a slow or silent server for the old one must
            // not hold up this sign-in.
            Task { await tellServer(pending, port: port) }
        }
        await connect(link.jid, credential: link.credential, port: port)
    }

    /// On launch: sign back in with the FAST token, if there is one.
    func restore() async {
        guard session == nil, let jid = storedAccount.flatMap(JID.init) else { return }
        guard store.loadFASTToken(for: jid.bare) != nil else {
            remember(nil)
            return
        }
        guard let port = connectPort else {
            phase = .failed(Self.badPort)
            return
        }
        phase = .signingIn
        await connect(jid, credential: nil, port: port)
    }

    func createLink() async throws -> (link: String, expires: Date) {
        guard let session else { throw CancellationError() }
        return try await session.createLoginLink()
    }

    func signOut() async {
        // As for confirm: a bad port is reported before the token is gone,
        // while it can still be revoked.
        guard let port = connectPort else {
            phase = .failed(Self.badPort)
            return
        }
        phase = .signedOut
        await tellServer(await forgetLocally(), port: port)
    }

    /// A FAST token this device has already forgotten, which the server
    /// must still be told to forget.
    private struct PendingSignOut {
        let jid: JID
        let token: FASTToken
    }

    /// Forget the stored account on this device at once, with or without an
    /// open session: close the session and take the FAST token out of the
    /// Keychain. Nothing here waits for the server, so an app quit at any
    /// later point leaves nothing to sign in with.
    private func forgetLocally() async -> PendingSignOut? {
        let open = session
        let kept = storedAccount.flatMap(JID.init)
        session = nil
        signedInAccount = nil
        remember(nil)
        await open?.disconnect()
        guard let kept, let token = store.loadFASTToken(for: kept.bare) else { return nil }
        store.deleteFASTToken(for: kept.bare)
        return PendingSignOut(jid: kept, token: token)
    }

    /// Have the server invalidate a token the device has already forgotten.
    /// A token it never hears about expires on its own.
    private func tellServer(_ pending: PendingSignOut?, port: Int) async {
        guard let pending else { return }
        try? await XMPPSession.invalidateFASTToken(
            pending.token, for: pending.jid, userAgent: userAgent, connectHost: connectHost,
            connectPort: port, trustedCertificates: trustedCertificates
        )
    }

    private func remember(_ account: String?) {
        storedAccount = account
        if let account {
            defaults.set(account, forKey: "account")
        } else {
            defaults.removeObject(forKey: "account")
        }
    }

    private func connect(_ jid: JID, credential: Credential?, port: Int) async {
        do {
            let session = XMPPSession()
            _ = try await session.connect(
                jid: jid, credential: credential, connectHost: connectHost, connectPort: port,
                trustedCertificates: trustedCertificates, fastStore: store, userAgent: userAgent
            )
            self.session = session
            remember(jid.bare)
            signedInAccount = jid.bare
            phase = .signedIn(await session.boundJID ?? jid.bare)
        } catch {
            // A refused FAST token is already deleted; then nothing is left
            // to sign out of.
            if store.loadFASTToken(for: jid.bare) == nil { remember(nil) }
            phase = .failed(error.localizedDescription)
        }
    }
}

enum Settings {
    static let host = "testServerHost"
    static let port = "testServerPort"
    static let ca = "testServerCA"
}
