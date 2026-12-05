// Login Links example app. Copyright (C) 2026 Baseco. AGPL-3.0.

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

    /// The account signed in now, shown when a new link would replace it.
    private(set) var signedInAccount: String?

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

    private var connectPort: Int {
        Int(defaults.string(forKey: Settings.port) ?? "") ?? 5222
    }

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
        if session != nil { await signOut() }
        phase = .signingIn
        await connect(link.jid, credential: link.credential)
    }

    /// On launch: sign back in with the FAST token, if there is one.
    func restore() async {
        guard session == nil,
              let jid = defaults.string(forKey: "account").flatMap(JID.init),
              store.loadFASTToken(for: jid.bare) != nil else { return }
        phase = .signingIn
        await connect(jid, credential: nil)
    }

    func createLink() async throws -> (link: String, expires: Date?) {
        guard let session else { throw CancellationError() }
        return try await session.createLoginLink()
    }

    /// Invalidate the FAST token on the server and delete it here. The
    /// library deletes it even when the server cannot be reached.
    func signOut() async {
        if let session {
            try? await session.signOut()
        }
        session = nil
        signedInAccount = nil
        defaults.removeObject(forKey: "account")
        phase = .signedOut
    }

    private func connect(_ jid: JID, credential: Credential?) async {
        do {
            let session = XMPPSession()
            _ = try await session.connect(
                jid: jid, credential: credential, connectHost: connectHost, connectPort: connectPort,
                trustedCertificates: trustedCertificates, fastStore: store, userAgent: userAgent
            )
            self.session = session
            defaults.set(jid.bare, forKey: "account")
            signedInAccount = jid.bare
            phase = .signedIn(await session.boundJID ?? jid.bare)
        } catch {
            phase = .failed(error.localizedDescription)
        }
    }
}

enum Settings {
    static let host = "testServerHost"
    static let port = "testServerPort"
    static let ca = "testServerCA"
}
