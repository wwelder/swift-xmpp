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

/// Negotiates and holds one XMPP session, per RFC 6120 §4–§7.
///
/// The negotiation is a fixed sequence — open a stream, read features, secure
/// it, authenticate, restart, bind a resource — where each step's result
/// decides the next. Written as a linear async function for that reason: the
/// order is the specification's, and a linear read of this file is a linear
/// read of the RFC.
public actor XMPPSession {
    public init() {}

    struct Namespace {
        static let stream = "http://etherx.jabber.org/streams"
        static let tls = "urn:ietf:params:xml:ns:xmpp-tls"
        static let sasl = "urn:ietf:params:xml:ns:xmpp-sasl"
        static let bind = "urn:ietf:params:xml:ns:xmpp-bind"
        static let client = "jabber:client"
        static let discoInfo = "http://jabber.org/protocol/disco#info"
        static let discoItems = "http://jabber.org/protocol/disco#items"
        static let streamManagement = StreamManagement.namespace
        static let clientState = "urn:xmpp:csi:0"
        static let carbons = "urn:xmpp:carbons:2"
        static let forward = "urn:xmpp:forward:0"
        static let push = "urn:xmpp:push:0"
        static let dataForms = "jabber:x:data"
        static let omemo = OMEMONamespace.encrypted
        static let mam = "urn:xmpp:mam:2"
        static let rsm = "http://jabber.org/protocol/rsm"
        static let chatStates = "http://jabber.org/protocol/chatstates"
        static let receipts = "urn:xmpp:receipts"
        static let chatMarkers = "urn:xmpp:chat-markers:0"
        static let replies = "urn:xmpp:reply:0"
        static let spoiler = "urn:xmpp:spoiler:0"
        static let reactions = "urn:xmpp:reactions:0"
        static let messageCorrect = "urn:xmpp:message-correct:0"
        static let retract = "urn:xmpp:message-retract:1"
        static let retractLegacy = "urn:xmpp:message-retract:0"
        static let oob = "jabber:x:oob"
        static let stanzaID = "urn:xmpp:sid:0"
    }

    public enum Failure: Error, LocalizedError {
        case noSharedMechanism(offered: [String])
        case authenticationRejected(String)
        case insecureServer
        case unexpected(String)
        case unsupported(String)

        public var errorDescription: String? {
            switch self {
            case let .noSharedMechanism(offered):
                offered.isEmpty
                    ? "The server offered no way to sign in."
                    : "This app cannot use any of the sign-in methods the server offers (\(offered.joined(separator: ",")))."
            case let .authenticationRejected(condition):
                condition == "not-authorized"
                    ? "Incorrect username or password."
                    : "The server rejected the sign-in (\(condition))."
            case .insecureServer:
                "The server does not support encryption, so the connection was refused."
            case let .unexpected(detail):
                "Unexpected response from the server: \(detail)."
            case let .unsupported(feature):
                "This server does not support \(feature)."
            }
        }
    }

    private var transport = StreamTransport()
    var testOnSendStanza: ((Stanza) -> Void)?
    private var parser = StreamParser()

    /// Raw bytes from the transport, in arrival order. A Task-per-read would let
    /// the actor run reads out of order and corrupt a stanza split across TCP
    /// reads (a real OMEMO bundle is always split); an AsyncStream preserves the
    /// order the socket produced.
    private var byteStream: AsyncStream<Data>?
    private var byteContinuation: AsyncStream<Data>.Continuation?
    private var byteConsumer: Task<Void, Never>?

    private func startBytePipeline() -> AsyncStream<Data>.Continuation {
        byteConsumer?.cancel()
        var captured: AsyncStream<Data>.Continuation!
        let stream = AsyncStream<Data> { continuation in captured = continuation }
        byteStream = stream
        byteContinuation = captured
        byteConsumer = Task { [weak self] in
            for await data in stream {
                await self?.ingest(data)
            }
        }
        return captured
    }

    private var features: Stanza?
    /// Stream features that arrived while nothing was waiting for them.
    private var unclaimedFeatures: Stanza?
    private var isSecure = false
    private var admission = SessionAdmission()
    private var management = StreamManagement()

    /// Kept so the session can re-establish itself without asking the caller
    /// to hold credentials and hand them back. A client that makes the user
    /// retype a password because a train went into a tunnel is not finished.
    private var jid: JID?
    private var credential: Credential?
    private var pin: String?
    private var connectHost: String?
    private var connectPort = 5222
    private var trustedCertificates: [Data] = []
    private var fastStore: FASTTokenStore?
    private var userAgent: UserAgent?

    /// Whether this session signs in over SASL2 when the server offers it.
    /// Only for what needs it: a login token, or a caller that keeps FAST
    /// tokens. Everyone else signs in exactly as before SASL2 support: RFC 6120
    /// SASL, a stream restart, RFC 6120 binding, and no `from` on the stream.
    private var usesSASL2 = false

    /// The account's server, where IQs "to the server" go: the domain the
    /// stream was opened to, which over SASL2 is the prepared one.
    private(set) var serverDomain: String?
    private var reconnectAttempt = 0
    private var isReconnecting = false
    private var deliberatelyClosed = false

    /// Whether the server will act on client state, and what we last told it.
    private var supportsClientState = false
    private var clientState: ClientState = .active

    /// XEP-0352. What the client is doing, from the server's point of view.
    public enum ClientState: Sendable {
        /// Someone is looking at the screen. Send everything.
        case active
        /// Backgrounded or asleep. The server may hold back or coalesce the
        /// traffic that only matters to a visible UI - presence churn, typing
        /// notifications - and deliver it when we come back.
        case inactive
    }

    /// Whether the server will hold our session open across a dropped
    /// connection. Callers show this: "reconnecting" and "signed out" are very
    /// different things to a user watching a spinner.
    public var canResume: Bool { management.resumeToken != nil }

    /// Elements the negotiation is waiting for, IQ replies by id, and active/completed MAM collectors.
    private var elementWaiters: [(Stanza) -> Bool] = []
    private var elementContinuations: [CheckedContinuation<Stanza, Error>] = []
    private var iqContinuations: [String: CheckedContinuation<Stanza, Error>] = [:]
    private var mamCollectors: [String: [ArchiveEntry]] = [:]
    private var mamQueryForIQ: [String: String] = [:]
    private var completedMAM: [String: [ArchiveEntry]] = [:]

    public private(set) var boundJID: String?

    /// Optional server-issued bearer token returned as an attribute on the
    /// SASL or SASL2 `<success/>` element (e.g. `<success jwt="..."/>`).
    public private(set) var saslSuccessToken: String?

    /// Bare JID of this session, used to tell our own messages from others'.
    private var ourBareJID = ""

    /// What happened on the stream, in order.
    ///
    /// One stream rather than a delegate with a dozen methods: a caller that
    /// wants only messages writes one `for await` and ignores the rest, and a
    /// caller that wants everything does not have to implement six callbacks
    /// to get there.
    public enum Event: Sendable {
        case rosterLoaded([Contact])
        case rosterChanged(Contact)
        case presence(ContactPresence)
        case message(Message)
        case chatState(ChatStateEvent)
        case receipt(ReceiptEvent)
        case chatMarker(ChatMarkerEvent)
        case reaction(ReactionEvent)
        case retraction(RetractionEvent)
        case roomMessage(RoomMessage)
        case roomPresence(RoomPresence)
        case roomError(RoomError)
        /// The connection dropped and we are trying to get it back. Distinct
        /// from `disconnected`, because a spinner and a login screen are very
        /// different answers to the same event.
        case reconnecting(attempt: Int)
        /// Back, with the same session: nothing was lost and nothing needs
        /// refetching.
        case resumed
        case disconnected(reason: String)
    }

    private var eventContinuation: AsyncStream<Event>.Continuation?

    public lazy var events: AsyncStream<Event> = {
        AsyncStream { continuation in
            self.eventContinuation = continuation
        }
    }()

    private func emit(_ event: Event) {
        eventContinuation?.yield(event)
    }

    // MARK: negotiation

    /// Connect, secure, authenticate and bind.
    ///
    /// - `credential`: what to sign in with. Nil means "sign in as this
    ///   device": with the FAST token `fastStore` holds for `jid`.
    /// - `connectHost`/`connectPort`: where the TCP connection goes when that
    ///   is not the JID's domain on 5222 (SRV, a hosting provider, a test rig).
    ///   The certificate is still checked against the JID's domain: that is
    ///   the server's identity, wherever it is reached.
    /// - `trustedCertificates`: DER certificates of extra CAs to trust, for a
    ///   private CA. The host name is still checked; only the anchor changes.
    /// - `fastStore` and `userAgent`: with both, the session signs in over
    ///   SASL2 (XEP-0388) when the server offers it, asks for a FAST token
    ///   (XEP-0484), keeps it in the store, and prefers it when reconnecting.
    ///   `userAgent.id` must be stable across launches.
    ///
    /// Without a login token and without FAST, nothing changes from before
    /// SASL2 support: RFC 6120 SASL, a stream restart, then RFC 6120 binding.
    public func connect(
        jid: JID, credential: Credential?, pinnedCertificateSHA256: String? = nil,
        connectHost: String? = nil, connectPort: Int = 5222,
        trustedCertificates: [Data] = [],
        fastStore: FASTTokenStore? = nil, userAgent: UserAgent? = nil
    ) async throws -> ServerCapabilities {
        // Checked before anything is replaced, so a refused call leaves an
        // open session as it was. The server spends a login token on first
        // use; without a store and a stable user agent the device would keep
        // nothing in its place.
        let isLoginToken: Bool
        if case .loginToken = credential { isLoginToken = true } else { isLoginToken = false }
        if isLoginToken, fastStore == nil || userAgent == nil { throw LoginTokenError.needsFASTStore }

        self.jid = jid
        self.credential = credential
        pin = pinnedCertificateSHA256
        self.connectHost = connectHost
        self.connectPort = connectPort
        self.trustedCertificates = trustedCertificates
        self.fastStore = fastStore
        self.userAgent = userAgent
        usesSASL2 = isLoginToken || (fastStore != nil && userAgent != nil)
        deliberatelyClosed = false

        let mechanisms = try await establish(jid: jid, purpose: .session)
        supportsClientState = features?.firstDescendant(xmlns: Namespace.clientState) != nil
        await enableStreamManagement()

        return try await discoverCapabilities(domain: serverDomain ?? jid.domain, mechanisms: mechanisms)
    }

    /// Why a connection is being made, which decides how far it goes.
    private enum Purpose {
        /// A new session: authenticate and bind a resource.
        case session
        /// Authenticate only; the caller resumes the old session (XEP-0198).
        case resume
        /// Authenticate with the FAST token one last time, with
        /// `invalidate='true'`, then hang up.
        case invalidateFAST
    }

    /// TCP, STARTTLS and authentication, then for a new session a bound
    /// resource. Returns the SASL mechanisms the server offered.
    private func establish(jid given: JID, purpose: Purpose) async throws -> [String] {
        admission.reset()
        // Over SASL2 the account is presented prepared (RFC 7622): lowercased,
        // with no final dot. ejabberd 26.09 refuses a SASL2 name in another
        // case even with the right password, and issues no FAST token to a
        // stream that names its domain in another case. RFC 6120 SASL keeps
        // the address as given, as before.
        let jid = usesSASL2 ? (JID(given.bare) ?? given) : given
        serverDomain = jid.domain
        transport.close()
        transport = StreamTransport()
        transport.pinnedCertificateSHA256 = pin
        transport.peerName = jid.domain
        transport.trustedCertificates = trustedCertificates
        let bytes = startBytePipeline()
        // yield() is thread-safe and order-preserving; calling it directly on
        // the transport thread (no Task, no actor hop) is what keeps a stanza
        // split across reads in one piece.
        transport.onBytes = { data in bytes.yield(data) }
        transport.onError = { [weak self] error in
            Task { await self?.handleTransportFailure(error) }
        }
        isSecure = false

        // The stream is always opened to the JID's domain (the XMPP realm), but
        // the TCP connection may go to a different host — SRV records, a
        // hosting provider, or a local test rig where the domain does not
        // resolve. `connectHost` is that override; without it, host == domain.
        try await transport.connect(host: connectHost ?? jid.domain, port: connectPort, directTLS: false)
        try await openStream(to: jid.domain, from: nil)

        // RFC 6120 §5: if the server offers STARTTLS, take it. We do not
        // continue in the clear when it does not — a password over a plaintext
        // stream is a password given away.
        guard features?.firstDescendant(xmlns: Namespace.tls) != nil else {
            throw Failure.insecureServer
        }
        // For SASL2, from here on the header names the account (RFC 6120
        // §4.7.1); not before, because in the clear it would tell the path who
        // is signing in. SASL2 and FAST are often offered only to a stream
        // that names its account.
        let from = usesSASL2 ? jid.bare : nil
        try await negotiateTLS(domain: jid.domain, from: from)

        if usesSASL2, let offer = SASL2.Offer(features: features) {
            try await authenticateSASL2(jid: jid, offer: offer, purpose: purpose)
            return offer.mechanisms
        }

        // RFC 6120 SASL: no FAST, a stream restart, then RFC 6120 binding.
        guard purpose != .invalidateFAST else { throw Failure.unsupported("FAST sign-in tokens") }
        let mechanisms = offeredMechanisms()
        guard let credential else { throw Failure.noSharedMechanism(offered: mechanisms) }
        // A login token is spent by the server on first use. Without SASL2
        // there is no FAST token to take its place, and the device would be
        // signed in once and never again.
        if case .loginToken = credential { throw Failure.unsupported("FAST sign-in tokens") }
        // The name as given: RFC 6120 SASL accepts it, as on main, and a
        // server may keep its SASL names case-sensitive.
        try await authenticate(jid: given, credential: credential, mechanisms: mechanisms)
        try await openStream(to: jid.domain, from: from) // §6.4.6: restart after SASL success
        if purpose == .session { try await bindResource() }
        return mechanisms
    }

    // MARK: SASL2 and FAST

    /// Authenticate over SASL2 (XEP-0388).
    ///
    /// With a credential, that credential is used, and a FAST token is
    /// requested alongside so the device need not present it again. Without
    /// one - and on every reconnect - the device's FAST token is used. A login
    /// token is dropped the moment it succeeds; it is never replayed.
    private func authenticateSASL2(jid: JID, offer: SASL2.Offer, purpose: Purpose) async throws {
        let agent = userAgent ?? UserAgent(id: UUID(), software: "SwiftXMPP")
        // A FAST token is only worth having if it can be kept and the same
        // user-agent id presented next time.
        let keepsTokens = fastStore != nil && userAgent != nil
        let fastMechanism = HT.supported.first(where: { offer.fastMechanisms.contains($0) })
        let requestToken = keepsTokens ? fastMechanism : nil

        let saved = keepsTokens ? fastStore?.loadFASTToken(for: jid.bare) : nil
        let fastUsable = saved.map { offer.fastMechanisms.contains($0.mechanism) && HT.supported.contains($0.mechanism) } ?? false
        if let saved, fastUsable, credential == nil || purpose != .session {
            let success: SASL2.Success
            do {
                success = try await authenticateFAST(
                    jid: jid, token: saved, agent: agent,
                    use: purpose == .invalidateFAST ? .invalidate : .signIn
                )
            } catch Failure.authenticationRejected(let condition) {
                // Deleted only when the server says the token itself is no
                // good: revoked, expired, or issued to another installation.
                // Any other condition (a temporary failure, a mechanism or
                // policy problem) says nothing about the token, so it is kept
                // for the next attempt.
                if Self.rejectsTheToken.contains(condition) {
                    fastStore?.deleteFASTToken(for: jid.bare)
                }
                throw Failure.authenticationRejected(condition)
            }
            try await finishSASL2(success, jid: jid, purpose: purpose, spentLoginToken: false)
            return
        }
        guard purpose != .invalidateFAST else {
            throw Failure.unsupported("FAST sign-in tokens")
        }
        guard let credential else { throw Failure.noSharedMechanism(offered: offer.mechanisms) }
        // A login token is spent by the server on first use, so it is only
        // sent to a server that can hand the device a FAST token in its place.
        let isLoginToken: Bool
        if case .loginToken = credential { isLoginToken = true } else { isLoginToken = false }
        if isLoginToken, requestToken == nil {
            throw Failure.unsupported("FAST sign-in tokens")
        }
        guard let mechanism = Mechanism.choose(for: credential, from: offer.mechanisms) else {
            throw Failure.noSharedMechanism(offered: offer.mechanisms)
        }
        guard !mechanism.carriesSecretVerbatim || isSecure else { throw Failure.insecureServer }

        let success: SASL2.Success
        if let variant = mechanism.scramVariant {
            guard case let .password(password) = credential else {
                throw Failure.noSharedMechanism(offered: offer.mechanisms)
            }
            var scram = SCRAM(variant: variant, username: jid.local, password: password)
            transport.send(SASL2.authenticate(
                mechanism: mechanism.rawValue, initialResponse: Data(scram.clientFirstMessage().utf8),
                userAgent: agent, requestFASTToken: requestToken
            ).xml)
            let challenge = try await waitForSASL2()
            guard challenge.name == "challenge",
                  let data = SASL2.decode(challenge.text),
                  let text = String(data: data, encoding: .utf8) else {
                throw Failure.authenticationRejected(SASL2.failureCondition(challenge))
            }
            transport.send(SASL2.response(Data(try scram.handle(challenge: text).utf8)).xml)
            let outcome = try await waitForSASL2()
            guard outcome.name == "success" else {
                throw Failure.authenticationRejected(SASL2.failureCondition(outcome))
            }
            success = SASL2.Success(outcome, fastMechanism: requestToken)
            // SCRAM is mutual and SASL2 carries the server's proof in
            // <additional-data/>. A server that cannot produce it did not
            // know the password.
            guard let proof = success.additionalData.flatMap({ String(data: $0, encoding: .utf8) }),
                  !proof.isEmpty else {
                throw Failure.unexpected("the server did not prove it knows the password")
            }
            try scram.handle(finalMessage: proof)
        } else {
            guard let initial = Mechanism.initialResponse(mechanism, credential: credential, jid: jid) else {
                throw Failure.noSharedMechanism(offered: offer.mechanisms)
            }
            transport.send(SASL2.authenticate(
                mechanism: mechanism.rawValue, initialResponse: initial,
                userAgent: agent, requestFASTToken: requestToken
            ).xml)
            let outcome = try await waitForSASL2()
            guard outcome.name == "success" else {
                throw Failure.authenticationRejected(SASL2.failureCondition(outcome))
            }
            success = SASL2.Success(outcome, fastMechanism: requestToken)
        }
        if !credential.isReusable { self.credential = nil }
        try await finishSASL2(success, jid: jid, purpose: purpose, spentLoginToken: isLoginToken)
    }

    /// SASL conditions that mean a FAST token will never work again.
    static let rejectsTheToken: Set<String> = ["not-authorized", "credentials-expired"]

    /// One FAST exchange (XEP-0484 with HT-SHA-256-NONE). The server must
    /// prove it holds the token too, or it is not the server that issued it.
    private func authenticateFAST(
        jid: JID, token: FASTToken, agent: UserAgent, use: SASL2.FASTUse
    ) async throws -> SASL2.Success {
        transport.send(SASL2.authenticate(
            mechanism: token.mechanism,
            initialResponse: HT.initialResponse(username: jid.local, token: token.token),
            userAgent: agent, requestFASTToken: nil, fast: use
        ).xml)
        let outcome = try await waitForSASL2()
        guard outcome.name == "success" else {
            throw Failure.authenticationRejected(SASL2.failureCondition(outcome))
        }
        let success = SASL2.Success(outcome, fastMechanism: token.mechanism)
        guard success.additionalData == HT.expectedServerData(token: token.token) else {
            throw Failure.unexpected("the server did not prove it holds this device's sign-in token")
        }
        return success
    }

    /// Validates and persists FAST / session tokens from a SASL2 `<success/>` element.
    /// Returns the captured session token (if any), or throws when a one-time login
    /// token was spent without receiving a usable FAST replacement token.
    static func processSASL2SuccessTokens(
        _ success: SASL2.Success,
        jid: JID,
        fastStore: FASTTokenStore?,
        spentLoginToken: Bool
    ) throws -> String? {
        if let token = success.fastToken, let expiry = token.expiry, expiry > Date() {
            fastStore?.saveFASTToken(token, for: jid.bare)
        } else if spentLoginToken {
            throw Failure.unexpected("the server issued no usable sign-in token for this device")
        }
        return success.sessionToken
    }

    /// Keep what the server handed over, read the features of the signed-in
    /// stream, and for a new session bind a resource.
    private func finishSASL2(
        _ success: SASL2.Success, jid: JID, purpose: Purpose, spentLoginToken: Bool
    ) async throws {
        if purpose == .invalidateFAST {
            fastStore?.deleteFASTToken(for: jid.bare)
            return
        }
        // A server may rotate the token on any sign-in (XEP-0484 §5). The
        // token must carry an expiry (XEP-0484 requires one) that is still
        // ahead; any other token could not sign this device in again, and is
        // not kept.
        do {
            if let sessionToken = try Self.processSASL2SuccessTokens(
                success, jid: jid, fastStore: fastStore, spentLoginToken: spentLoginToken
            ) {
                saslSuccessToken = sessionToken
            }
        } catch {
            // The link is used up and nothing usable replaced it: reported,
            // not passed off as a sign-in the device could repeat.
            disconnect()
            throw error
        }
        // SASL2 has no stream restart: the server follows <success/> with the
        // features of the signed-in stream (XEP-0388 §2.6.1). Stream
        // management and client state are negotiated from these, not from the
        // list offered before authentication.
        features = try await nextStreamFeatures()
        if purpose == .session {
            // RFC 6120 binding on the same stream. Not Bind 2: see SASL2.
            guard features?.firstDescendant(xmlns: Namespace.bind) != nil else {
                disconnect()
                throw Failure.unsupported("resource binding without Bind 2")
            }
            try await bindResource()
        }
    }

    private func waitForSASL2() async throws -> Stanza {
        let element = try await waitForElement { $0.xmlns == SASL2.namespace }
        // <continue/> asks for a second factor or a password change (XEP-0388
        // tasks). Not supported here, and reported rather than hung on.
        guard element.name != "continue" else {
            throw Failure.unsupported("the extra sign-in step this server asks for")
        }
        return element
    }

    /// Sign this device out for good: forget its FAST token on the server
    /// (XEP-0484 `invalidate='true'`) and in the store.
    ///
    /// The token leaves the store before the server is contacted, so signing
    /// out never leaves a usable credential on the device, however slow or
    /// unreachable the server is, and even if the app quits while waiting. The
    /// server is told with a copy held only in memory; a token it never hears
    /// about expires on its own.
    public static func invalidateFASTToken(
        for jid: JID, store: FASTTokenStore, userAgent: UserAgent,
        connectHost: String? = nil, connectPort: Int = 5222,
        trustedCertificates: [Data] = [], pinnedCertificateSHA256: String? = nil
    ) async throws {
        // A setting that cannot work is reported before the token leaves the
        // store, so a corrected retry can still tell the server.
        guard (1...65535).contains(connectPort) else {
            throw StreamTransport.Failure.cannotConnect(host: connectHost ?? jid.domain, port: connectPort)
        }
        guard let token = store.loadFASTToken(for: jid.bare) else { return }
        store.deleteFASTToken(for: jid.bare)
        try await invalidateFASTToken(
            token, for: jid, userAgent: userAgent, connectHost: connectHost,
            connectPort: connectPort, trustedCertificates: trustedCertificates,
            pinnedCertificateSHA256: pinnedCertificateSHA256
        )
    }

    /// Tell the server to forget a FAST token the caller has already taken
    /// out of its store. For an app that must forget the account on the
    /// device at once and may let the server part finish in the background,
    /// such as when another account is signing in on the same device.
    public static func invalidateFASTToken(
        _ token: FASTToken, for jid: JID, userAgent: UserAgent,
        connectHost: String? = nil, connectPort: Int = 5222,
        trustedCertificates: [Data] = [], pinnedCertificateSHA256: String? = nil
    ) async throws {
        let session = XMPPSession()
        try await session.runInvalidation(
            jid: jid, store: MemoryFASTStore(token, for: jid.bare), userAgent: userAgent,
            connectHost: connectHost, connectPort: connectPort,
            trustedCertificates: trustedCertificates, pin: pinnedCertificateSHA256
        )
    }

    private func runInvalidation(
        jid: JID, store: FASTTokenStore, userAgent: UserAgent, connectHost: String?,
        connectPort: Int, trustedCertificates: [Data], pin: String?
    ) async throws {
        self.jid = jid
        credential = nil
        self.pin = pin
        self.connectHost = connectHost
        self.connectPort = connectPort
        self.trustedCertificates = trustedCertificates
        fastStore = store
        self.userAgent = userAgent
        usesSASL2 = true
        // Nothing to recover if this connection drops.
        deliberatelyClosed = true
        do {
            _ = try await establish(jid: jid, purpose: .invalidateFAST)
        } catch {
            transport.close()
            throw error
        }
        transport.send("</stream:stream>")
        transport.close()
    }

    /// Close the session and invalidate this device's FAST token. What a
    /// "Sign out" button calls.
    public func signOut() async throws {
        disconnect()
        guard let jid, let fastStore, let userAgent else { return }
        try await Self.invalidateFASTToken(
            for: jid, store: fastStore, userAgent: userAgent, connectHost: connectHost,
            connectPort: connectPort, trustedCertificates: trustedCertificates,
            pinnedCertificateSHA256: pin
        )
    }

    public func disconnect() {
        deliberatelyClosed = true
        omemoStateWriter?.invalidate()
        encryptedDrainTask?.cancel()
        encryptedDrainTask = nil
        encryptedQueue.removeAll()
        processingEncryptedQueue = false
        joinedRooms.removeAll()
        saslSuccessToken = nil
        admission.reset()
        failAllWaiters(with: StreamTransport.Failure.closedByPeer)
        let unavailable = boundJID == nil ? "" : Stanza("presence", ["type": "unavailable"]).xml
        transport.finish(unavailable + "</stream:stream>")
    }

    private func openStream(to domain: String, from: String?) async throws {
        parser.reset()
        features = nil
        unclaimedFeatures = nil
        let fromAttribute = from.map { " from='\(Stanza.escape($0, inAttribute: true))'" } ?? ""
        transport.send(
            "<?xml version='1.0'?><stream:stream to='\(Stanza.escape(domain, inAttribute: true))'\(fromAttribute) "
                + "xmlns='\(Namespace.client)' xmlns:stream='\(Namespace.stream)' version='1.0'>"
        )
        let features = try await waitForElement { $0.name.hasSuffix("features") }
        self.features = features
    }

    /// The next `<stream:features/>` on this stream, whether it has arrived
    /// already or not.
    private func nextStreamFeatures() async throws -> Stanza {
        if let features = unclaimedFeatures {
            unclaimedFeatures = nil
            return features
        }
        return try await waitForElement { $0.name.hasSuffix("features") }
    }

    private func negotiateTLS(domain: String, from: String?) async throws {
        transport.send("<starttls xmlns='\(Namespace.tls)'/>")
        let response = try await waitForElement { $0.xmlns == Namespace.tls }
        guard response.name == "proceed" else {
            throw Failure.unexpected("STARTTLS was refused")
        }
        try transport.startTLS()
        try await openStream(to: domain, from: from) // §5.4.3.3: the stream restarts
        guard transport.isTLSVerified else {
            disconnect()
            throw Failure.insecureServer
        }
        isSecure = true
    }

    private func offeredMechanisms() -> [String] {
        features?.firstDescendant(xmlns: Namespace.sasl)?
            .childrenNamed("mechanism").map(\.text) ?? []
    }

    private func authenticate(
        jid: JID, credential: Credential, mechanisms: [String]
    ) async throws {
        guard let mechanism = Mechanism.choose(for: credential, from: mechanisms) else {
            throw Failure.noSharedMechanism(offered: mechanisms)
        }
        // A mechanism that sends the secret as-is is only safe on an encrypted
        // stream. We always have one by here, but the check is cheap and the
        // consequence of getting it wrong is the credential in plaintext.
        guard !mechanism.carriesSecretVerbatim || isSecure else {
            throw Failure.insecureServer
        }

        guard let variant = mechanism.scramVariant else {
            return try await authenticateVerbatim(
                jid: jid, credential: credential, mechanism: mechanism
            )
        }

        guard case let .password(password) = credential else {
            throw Failure.noSharedMechanism(offered: mechanisms)
        }
        var scram = SCRAM(variant: variant, username: jid.local, password: password)
        let first = scram.clientFirstMessage()
        transport.send(
            "<auth xmlns='\(Namespace.sasl)' mechanism='\(mechanism.rawValue)'>"
                + Data(first.utf8).base64EncodedString() + "</auth>"
        )

        let challenge = try await waitForElement { $0.xmlns == Namespace.sasl }
        guard challenge.name == "challenge",
              let decoded = Data(base64Encoded: challenge.text),
              let text = String(data: decoded, encoding: .utf8) else {
            throw Failure.authenticationRejected(challenge.children.first?.name ?? challenge.name)
        }

        let final = try scram.handle(challenge: text)
        transport.send(
            "<response xmlns='\(Namespace.sasl)'>"
                + Data(final.utf8).base64EncodedString() + "</response>"
        )

        let outcome = try await waitForElement { $0.xmlns == Namespace.sasl }
        guard outcome.name == "success" else {
            throw Failure.authenticationRejected(outcome.children.first?.name ?? "unknown")
        }
        // Prove the server also knew the password. Not optional.
        if let decoded = Data(base64Encoded: outcome.text),
           let text = String(data: decoded, encoding: .utf8), !text.isEmpty {
            try scram.handle(finalMessage: text)
        }
        if let jwt = outcome["jwt"], !jwt.isEmpty {
            saslSuccessToken = jwt
        }
    }

    /// The mechanisms that hand the secret to the server as it is: PLAIN for
    /// a password or a login token, `X-OAUTH2` and `OAUTHBEARER` (RFC 7628)
    /// for a bearer token. All of them give the secret away to whoever is on
    /// the other end, which is why the encrypted-stream check above is not
    /// optional. What mints a token is deliberately outside this library.
    private func authenticateVerbatim(
        jid: JID, credential: Credential, mechanism: Mechanism
    ) async throws {
        guard let payload = Mechanism.initialResponse(mechanism, credential: credential, jid: jid) else {
            throw Failure.noSharedMechanism(offered: [mechanism.rawValue])
        }
        transport.send(
            "<auth xmlns='\(Namespace.sasl)' mechanism='\(mechanism.rawValue)'>"
                + payload.base64EncodedString() + "</auth>"
        )
        let outcome = try await waitForElement { $0.xmlns == Namespace.sasl }
        guard outcome.name == "success" else {
            throw Failure.authenticationRejected(outcome.children.first?.name ?? "unknown")
        }
        if let jwt = outcome["jwt"], !jwt.isEmpty {
            saslSuccessToken = jwt
        }
    }

    private func bindResource() async throws {
        let id = UUID().uuidString
        guard let account = jid?.bare else { throw Failure.unexpected("no account to bind") }
        admission.beginBinding(id: id, account: account)
        defer { admission.cancelBinding() }
        transport.send(
            Stanza("iq", ["type": "set", "id": id], children: [
                Stanza("bind", ["xmlns": Namespace.bind]),
            ]).xml
        )
        let reply = try await waitForIQ(id: id)
        guard admission.authenticated,
              reply.child("bind", xmlns: Namespace.bind)?.childText("jid") == boundJID else {
            throw Failure.unexpected("the server bound an unexpected account")
        }
    }

    /// XEP-0198. Requested after binding, because a managed stream counts
    /// stanzas and there are none before the resource exists.
    ///
    /// A server that does not offer it is not an error: the session simply has
    /// no safety net, which is how every XMPP client worked for a decade.
    private func enableStreamManagement() async {
        guard features?.firstDescendant(xmlns: Namespace.streamManagement) != nil else { return }
        transport.send(management.enableRequest)
        // <enabled/> is applied the moment it arrives (see deliver); this
        // only waits for the answer, whichever it is.
        _ = try? await waitForElement { $0.xmlns == Namespace.streamManagement }
    }

    /// Tell the server whether anyone is looking.
    ///
    /// Worth doing on every foreground and background transition. On mobile the
    /// saving is real: presence churn in a busy roster and typing notifications
    /// are most of the traffic a backgrounded client would otherwise wake for,
    /// and none of it changes anything the user can see.
    ///
    /// Silently a no-op when the server does not support it, because a client
    /// that refuses to run against a plain server is not a generic client.
    public func setClientState(_ state: ClientState) {
        clientState = state
        guard supportsClientState else { return }
        let element = state == .active ? "active" : "inactive"
        // Not a stanza, so it is not counted for stream management.
        transport.send("<\(element) xmlns='\(Namespace.clientState)'/>")
    }

    /// XEP-0357. Register this device so the server can wake it through an
    /// app server when a message arrives and the connection is gone.
    ///
    /// `service` is the app server's JID and `node` identifies this device to
    /// it - on Apple platforms, the APNs token. The app server itself is
    /// infrastructure the app's operator runs (a stock ejabberd cannot reach
    /// APNs; only the certificate holder can); this is only the client's half.
    ///
    /// Throws when the server does not support push, because unlike carbons or
    /// client state this is something the user needs to know about: without it
    /// a backgrounded phone receives nothing, and they should be told rather
    /// than left to conclude the app is broken.
    public func enablePush(service: String, node: String, secret: String? = nil) async throws {
        guard supportsPush else { throw Failure.unsupported("push notifications") }
        var options: [Stanza] = [
            Stanza("field", ["var": "FORM_TYPE"],
                   children: [Stanza("value", text: "http://jabber.org/protocol/pubsub#publish-options")]),
        ]
        if let secret {
            options.append(Stanza("field", ["var": "secret"], children: [Stanza("value", text: secret)]))
        }
        let id = UUID().uuidString
        sendCounted(Stanza("iq", ["type": "set", "id": id], children: [
            Stanza("enable", ["xmlns": Namespace.push, "jid": service, "node": node], children: [
                Stanza("x", ["xmlns": Namespace.dataForms, "type": "submit"], children: options),
            ]),
        ]))
        _ = try await waitForIQ(id: id)
    }

    public func disablePush(service: String, node: String? = nil) async throws {
        var attrs = ["xmlns": Namespace.push, "jid": service]
        if let node { attrs["node"] = node }
        let id = UUID().uuidString
        sendCounted(Stanza("iq", ["type": "set", "id": id], children: [Stanza("disable", attrs)]))
        _ = try await waitForIQ(id: id)
    }

    /// Whether the server offered XEP-0357 in disco#info.
    public private(set) var supportsPush = false

    // MARK: OMEMO

    final class SerializedOMEMOStateWriter: @unchecked Sendable {
        private let lock = NSLock()
        private let store: OMEMOKeyStore
        private var lastRevision: UInt64 = 0
        private var invalidated = false

        init(store: OMEMOKeyStore) {
            self.store = store
        }

        func invalidate() {
            lock.withLock { invalidated = true }
        }

        func write(revision: UInt64, data: Data) throws {
            try lock.withLock {
                guard !invalidated else { throw OMEMOError.storageUnavailable }
                guard revision >= lastRevision else { return }
                try store.saveState(data)
                lastRevision = revision
            }
        }
    }

    private var omemo: OMEMOEngine?
    public var omemoDeviceID: UInt32? { get async { omemo?.deviceID } }
    private var omemoStore: OMEMOKeyStore?
    private var omemoStateWriter: SerializedOMEMOStateWriter?
    private var isPreparingOMEMO = false
    private var prepareOMEMOWaiters: [CheckedContinuation<Void, Error>] = []
    private var encryptedQueue: [(element: Stanza, sender: String, counterpart: String, isOutgoing: Bool)] = []
    private var processingEncryptedQueue = false
    private var encryptedDrainTask: Task<Void, Never>?
    var joinedRooms: Set<String> = []

    /// Initialize the local OMEMO engine from `store` BEFORE sending initial `<presence/>`
    /// so queued offline encrypted messages can be decrypted immediately upon arrival.
    /// Propagates storage and state-decoding errors instead of silently resetting sessions.
    public func prepareOMEMO(store: OMEMOKeyStore) async throws {
        if omemo != nil { return }
        if isPreparingOMEMO {
            try await withCheckedThrowingContinuation { continuation in
                prepareOMEMOWaiters.append(continuation)
            }
            return
        }
        isPreparingOMEMO = true
        do {
            let writer = SerializedOMEMOStateWriter(store: store)
            let engine: OMEMOEngine
            if let saved = store.loadIdentity() {
                if let stateData = try store.loadState() {
                    engine = try OMEMOEngine(identity: saved.identity, deviceID: saved.deviceID, stateData: stateData)
                } else {
                    engine = OMEMOEngine(identity: saved.identity, deviceID: saved.deviceID)
                    let (rev, data) = try await engine.exportStateWithRevision()
                    try writer.write(revision: rev, data: data)
                }
            } else {
                engine = OMEMOEngine()
                store.saveIdentity(seed: await engine.identitySeed, deviceID: engine.deviceID)
                guard let verified = store.loadIdentity(), verified.deviceID == engine.deviceID else {
                    throw OMEMOError.storageUnavailable
                }
                let (rev, data) = try await engine.exportStateWithRevision()
                try writer.write(revision: rev, data: data)
            }
            await engine.setBundleSource(PEPBundleSource(session: self))
            omemoStore = store
            omemoStateWriter = writer
            omemo = engine
            isPreparingOMEMO = false
            let waiters = prepareOMEMOWaiters
            prepareOMEMOWaiters = []
            for waiter in waiters { waiter.resume() }
            if !encryptedQueue.isEmpty, !processingEncryptedQueue {
                processingEncryptedQueue = true
                encryptedDrainTask = Task { await drainEncryptedQueue() }
            }
        } catch {
            isPreparingOMEMO = false
            let waiters = prepareOMEMOWaiters
            prepareOMEMOWaiters = []
            for waiter in waiters { waiter.resume(throwing: error) }
            throw error
        }
    }

    /// Publish this device's OMEMO prekey bundle and device list to PEP.
    /// Call after `prepareOMEMO(store:)` once the session is connected.
    public func publishOMEMO() async throws {
        guard omemo != nil else { throw OMEMOError.malformedMessage }
        try await publishOMEMOBundle()
        try await addSelfToDeviceList()
    }

    /// Turn on OMEMO for this session: initialize local state from `store` and
    /// publish our prekey bundle and device id to PEP so peers can encrypt to us.
    public func enableOMEMO(store: OMEMOKeyStore) async throws {
        try await prepareOMEMO(store: store)
        try await publishOMEMO()
    }

    private func persistOMEMOState() async throws {
        guard let omemo, let writer = omemoStateWriter else { return }
        let (rev, data) = try await omemo.exportStateWithRevision()
        try writer.write(revision: rev, data: data)
    }

    private func publishOMEMOBundle() async throws {
        guard let omemo else { return }
        let bundle = try await omemo.bundle()
        _ = try await sendIQ(type: "set", child: OMEMOPublishing.publishBundle(bundle, deviceID: omemo.deviceID))
    }

    /// Add our device id to the published list without dropping the ids already
    /// there. Overwriting the list makes our other devices vanish for everyone,
    /// which is the classic OMEMO footgun.
    private func addSelfToDeviceList() async throws {
        guard let omemo else { return }
        let existing = (try? await fetchDeviceList(for: ourBareJID)) ?? []
        let ids = existing.contains(omemo.deviceID) ? existing : existing + [omemo.deviceID]
        _ = try await sendIQ(type: "set", child: OMEMOPublishing.publishDeviceList(ids))
    }

    func fetchDeviceList(for jid: String) async throws -> [UInt32] {
        let reply = try await sendIQ(type: "get", to: jid, child: OMEMOPublishing.fetchDeviceList())
        return OMEMOPublishing.parseDeviceList(reply.child("pubsub") ?? reply)
    }

    func fetchBundle(for jid: String, deviceID: UInt32) async throws -> OMEMOBundle {
        let reply = try await sendIQ(type: "get", to: jid, child: OMEMOPublishing.fetchBundle(deviceID: deviceID))
        guard let bundle = OMEMOPublishing.parseBundle(reply.child("pubsub") ?? reply) else {
            throw OMEMOError.malformedMessage
        }
        return bundle
    }

    /// Send an OMEMO-encrypted message. The body never appears in the clear;
    /// the optional plaintext fallback is only a hint for clients that cannot
    /// do OMEMO, and callers who want no fallback pass none.
    @discardableResult
    public func sendEncrypted(
        _ body: String,
        to jid: String,
        replyTo: String? = nil,
        replyToAuthor: String? = nil,
        threadID: String? = nil,
        plaintextFallback: Bool = false
    ) async throws -> Message {
        guard let omemo else { throw OMEMOError.malformedMessage }
        let canonicalJID = JID(jid)?.bare ?? jid.lowercased()
        let writer = omemoStateWriter
        // Atomically encrypt (to recipient + own sibling devices) and durably persist state BEFORE transmitting.
        let encrypted = try await omemo.encryptAndPersist(
            Data(body.utf8),
            for: canonicalJID,
            ownJID: ourBareJID.isEmpty ? nil : ourBareJID,
            allowPartialDevices: true
        ) { rev, data in
            try writer?.write(revision: rev, data: data)
        }
        let id = UUID().uuidString
        var children: [Stanza] = [
            encrypted.element(),
            Stanza("origin-id", ["xmlns": Namespace.stanzaID, "id": id]),
        ]
        if plaintextFallback {
            children.append(Stanza("body", text: "This message is OMEMO-encrypted."))
        }
        if let replyTo, !replyTo.isEmpty {
            var replyAttrs = ["xmlns": Namespace.replies, "id": replyTo]
            if let replyToAuthor, !replyToAuthor.isEmpty { replyAttrs["to"] = replyToAuthor }
            children.append(Stanza("reply", replyAttrs))
        }
        let cleanThread = threadID?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let cleanThread, !cleanThread.isEmpty {
            children.append(Stanza("thread", text: cleanThread))
        }
        // EME (XEP-0380): tell a receiving client what it failed to decrypt.
        children.append(Stanza("encryption", ["xmlns": "urn:xmpp:eme:0", "namespace": Namespace.omemo]))
        sendCounted(Stanza("message", ["to": canonicalJID, "type": "chat", "id": id, "from": ourBareJID], children: children))
        requestAcknowledgement()
        return Message(
            id: id,
            counterpart: canonicalJID,
            body: body,
            isOutgoing: true,
            timestamp: Date(),
            originID: id,
            replyToID: replyTo?.isEmpty == false ? replyTo : nil,
            isEncrypted: true,
            threadID: cleanThread?.isEmpty == false ? cleanThread : nil
        )
    }

    static func encryptedMessageRouting(
        _ element: Stanza,
        ourBareJID: String
    ) -> (sender: String, counterpart: String, isOutgoing: Bool) {
        let rawFrom = element.from ?? ""
        let bareFrom = rawFrom.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? rawFrom
        let canonicalFrom = JID(bareFrom)?.bare ?? bareFrom.lowercased()

        let rawTo = element.to ?? ""
        let bareTo = rawTo.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? rawTo
        let canonicalTo = JID(bareTo)?.bare ?? bareTo.lowercased()

        let canonicalOur = JID(ourBareJID)?.bare ?? ourBareJID.lowercased()
        let isOutgoing = !canonicalOur.isEmpty && canonicalFrom == canonicalOur
        let counterpart = isOutgoing ? canonicalTo : canonicalFrom
        return (sender: canonicalFrom, counterpart: counterpart, isOutgoing: isOutgoing)
    }

    private func enqueueEncryptedMessage(_ element: Stanza) {
        let routing = Self.encryptedMessageRouting(element, ourBareJID: ourBareJID)
        encryptedQueue.append((element, routing.sender, routing.counterpart, routing.isOutgoing))
        guard !processingEncryptedQueue, !isPreparingOMEMO, omemo != nil else { return }
        processingEncryptedQueue = true
        encryptedDrainTask = Task { await drainEncryptedQueue() }
    }

    private func drainEncryptedQueue() async {
        while !encryptedQueue.isEmpty {
            if Task.isCancelled || deliberatelyClosed { break }
            let next = encryptedQueue.removeFirst()
            await handleEncryptedMessage(
                next.element,
                sender: next.sender,
                counterpart: next.counterpart,
                isOutgoing: next.isOutgoing
            )
        }
        processingEncryptedQueue = false
        encryptedDrainTask = nil
    }

    private func handleEncryptedMessage(
        _ element: Stanza,
        sender: String,
        counterpart: String,
        isOutgoing: Bool
    ) async {
        guard !deliberatelyClosed, let omemo,
              let encryptedElement = element.child("encrypted", xmlns: Namespace.omemo),
              let encrypted = EncryptedElement.parse(encryptedElement)
        else { return }
        let replyTo = element.child("reply", xmlns: Namespace.replies)?["id"]
        let cleanReply = replyTo?.isEmpty == false ? replyTo : nil
        let rawThread = element.childText("thread")?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanThread = rawThread?.isEmpty == false ? rawThread : nil
        let rawOrigin = element.child("origin-id", xmlns: Namespace.stanzaID)?["id"]
        let cleanOrigin = rawOrigin?.isEmpty == false ? rawOrigin : nil
        let ownArchiveStanzaID = element.childrenNamed("stanza-id", xmlns: Namespace.stanzaID)
            .first(where: { $0["by"] == ourBareJID && !($0["id"] ?? "").isEmpty })?["id"]
        let cleanID = (element.id?.isEmpty == false ? element.id : nil) ?? cleanOrigin ?? ownArchiveStanzaID ?? UUID().uuidString
        let msgTimestamp: Date
        if let stamp = element.child("delay")?["stamp"], let parsed = Message.parseISO8601(stamp) {
            msgTimestamp = parsed
        } else {
            msgTimestamp = Date()
        }
        do {
            let plaintext = try await omemo.decrypt(encrypted, from: sender)
            let replenished = await omemo.replenishPreKeysIfNeeded()
            // Persist state (including any newly generated OPKs) BEFORE publishing to PEP.
            do {
                try await persistOMEMOState()
                if replenished {
                    try? await publishOMEMOBundle()
                }
            } catch {
                // Do not publish newly generated OPKs whose private keys could not be persisted.
            }
            guard let plaintext else { return } // key-transport
            emit(.message(Message(
                id: cleanID,
                counterpart: counterpart,
                body: String(decoding: plaintext, as: UTF8.self),
                isOutgoing: isOutgoing,
                timestamp: msgTimestamp,
                originID: cleanOrigin,
                stanzaID: ownArchiveStanzaID,
                replyToID: cleanReply,
                isEncrypted: true,
                threadID: cleanThread
            )))
        } catch {
            emit(.message(Message(
                id: cleanID,
                counterpart: counterpart,
                body: "[could not decrypt this OMEMO message]",
                isOutgoing: isOutgoing,
                timestamp: msgTimestamp,
                originID: cleanOrigin,
                stanzaID: ownArchiveStanzaID,
                replyToID: nil,
                isEncrypted: false,
                threadID: cleanThread
            )))
        }
    }


    /// Ask the server to confirm what it has handled. Worth doing before the
    /// app goes to the background: the answer decides whether a message the
    /// user just sent is safe or needs resending.
    public func requestAcknowledgement() {
        guard management.isEnabled else { return }
        transport.send(management.ackRequest)
    }

    private func discoverCapabilities(
        domain: String, mechanisms: [String]
    ) async throws -> ServerCapabilities {
        // A server that answers neither query is not an error: it simply gets
        // the baseline client, which is the right outcome.
        async let info = try? request(
            to: domain, query: Stanza("query", ["xmlns": Namespace.discoInfo])
        )
        async let items = try? request(
            to: domain, query: Stanza("query", ["xmlns": Namespace.discoItems])
        )

        let features = await info?.child("query")?.childrenNamed("feature")
            .compactMap { $0["var"] } ?? []

        // XEP-0357 §4: push support is advertised on the *account*, not the
        // server. A client that only asks the domain concludes no server
        // supports push, and that is a wrong answer that looks like a right
        // one on every server it is tested against.
        let account = try? await request(
            to: ourBareJID, query: Stanza("query", ["xmlns": Namespace.discoInfo])
        )
        supportsPush = account?.child("query")?.childrenNamed("feature")
            .contains { $0["var"] == Namespace.push } ?? false
        let services = await items?.child("query")?.childrenNamed("item")
            .compactMap { $0["jid"] } ?? []

        return ServerCapabilities(
            saslMechanisms: mechanisms, services: services, features: features
        )
    }

    // MARK: what a client actually does

    /// Fetch the roster (RFC 6121 §2.1) and announce ourselves.
    ///
    /// Presence is sent after the roster attempt on purpose: when the server
    /// supports rosters, we learn about contacts before presence arrives.
    /// Per RFC 6121 §2.1.3 the roster get omits `to`, and a roster error
    /// (e.g. `service-unavailable` on servers without roster support) is
    /// non-fatal so carbons and initial `<presence/>` are always sent.
    public func start() async throws {
        do {
            let reply = try await sendIQ(
                type: "get",
                to: nil,
                child: Stanza("query", ["xmlns": "jabber:iq:roster"])
            )
            let contacts = reply.child("query")?.children.compactMap(Contact.init) ?? []
            emit(.rosterLoaded(contacts))
        } catch Failure.unexpected {
            // IQ type='error' (e.g. service-unavailable, feature-not-implemented): non-fatal,
            // and do not emit an empty roster so existing cached contacts are preserved.
        }
        await enableCarbons()
        sendCounted(Stanza("presence"))
    }

    /// Re-fetch the roster (RFC 6121 §2.1.3, omitting `to`) without failing the session if unsupported.
    public func refreshRoster() async {
        guard let reply = try? await sendIQ(
            type: "get",
            to: nil,
            child: Stanza("query", ["xmlns": "jabber:iq:roster"])
        ) else { return }
        let contacts = reply.child("query")?.children.compactMap(Contact.init) ?? []
        emit(.rosterLoaded(contacts))
    }

    /// XEP-0280. Ask the server to copy us on conversations happening on our
    /// other devices, in both directions, so a reply typed on a laptop shows
    /// up in the phone's thread instead of the thread going silent.
    ///
    /// Failure is not an error: a server without carbons is a server where
    /// each device sees only its own half, which is how it worked before and
    /// still works.
    private func enableCarbons() async {
        let id = UUID().uuidString
        sendCounted(Stanza("iq", ["type": "set", "id": id],
                           children: [Stanza("enable", ["xmlns": Namespace.carbons])]))
        _ = try? await waitForIQ(id: id)
    }

    /// Send a chat message. Returns the message as sent, so a caller can match it
    /// to a delivery receipt, chat marker, correction, or retraction later.
    @discardableResult
    public func send(_ body: String, to jid: String) -> Message? {
        send(body, to: jid, replyTo: nil, replyToAuthor: nil, replacing: nil, oobURL: nil, requestReceipt: false)
    }

    /// Send a chat message with optional standard XEP extensions:
    /// - `replyTo`: XEP-0461 quoted reply target message ID
    /// - `replyToAuthor`: XEP-0461 `to` attribute identifying the referenced message's author (defaults to `jid`)
    /// - `replacing`: XEP-0308 last message correction target ID
    /// - `oobURL`: XEP-0066 out-of-band attachment URL (used as fallback body when `body` is empty)
    /// - `requestReceipt`: XEP-0184 delivery receipt request + XEP-0333 markable hint
    @discardableResult
    public func send(
        _ body: String,
        to jid: String,
        replyTo: String? = nil,
        replyToAuthor: String? = nil,
        replacing: String? = nil,
        oobURL: String? = nil,
        requestReceipt: Bool = false,
        threadID: String? = nil,
        isSpoiler: Bool = false,
        spoilerHint: String? = nil
    ) -> Message? {
        let effectiveBody = body.isEmpty ? (oobURL ?? "") : body
        guard !effectiveBody.isEmpty else { return nil }
        let id = UUID().uuidString
        var children: [Stanza] = [
            Stanza("body", text: effectiveBody),
            Stanza("origin-id", ["xmlns": Namespace.stanzaID, "id": id]),
        ]
        if let replyTo, !replyTo.isEmpty {
            let author = (replyToAuthor?.isEmpty == false ? replyToAuthor : nil) ?? jid
            children.append(Stanza("reply", ["xmlns": Namespace.replies, "to": author, "id": replyTo]))
        }
        if let replacing, !replacing.isEmpty {
            children.append(Stanza("replace", ["xmlns": Namespace.messageCorrect, "id": replacing]))
        }
        if let oobURL, !oobURL.isEmpty {
            children.append(Stanza("x", ["xmlns": Namespace.oob], children: [Stanza("url", text: oobURL)]))
        }
        if let cleanThread = threadID?.trimmingCharacters(in: .whitespacesAndNewlines), !cleanThread.isEmpty {
            children.append(Stanza("thread", text: cleanThread))
        }
        if isSpoiler {
            let cleanHint = spoilerHint?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            children.append(Stanza("spoiler", ["xmlns": Namespace.spoiler], text: cleanHint))
        }
        if requestReceipt {
            children.append(Stanza("request", ["xmlns": Namespace.receipts]))
            children.append(Stanza("markable", ["xmlns": Namespace.chatMarkers]))
        }
        let stanza = Stanza(
            "message",
            ["to": jid, "type": "chat", "id": id, "from": ourBareJID],
            children: children
        )
        sendCounted(stanza)
        requestAcknowledgement()
        return Message(from: stanza, ourBareJID: ourBareJID)
    }

    /// XEP-0085. Send a chat state notification (e.g. `composing`, `paused`, `active`).
    public func sendChatState(_ state: ChatState, to jid: String) {
        let stanza = Stanza(
            "message",
            ["to": jid, "type": "chat", "id": UUID().uuidString],
            children: [Stanza(state.rawValue, ["xmlns": Namespace.chatStates])]
        )
        sendCounted(stanza)
    }

    /// XEP-0184. Acknowledge receipt of a message by its stanza ID.
    public func sendReceipt(for messageID: String, to jid: String) {
        guard !messageID.isEmpty else { return }
        let stanza = Stanza(
            "message",
            ["to": jid, "type": "chat", "id": UUID().uuidString],
            children: [Stanza("received", ["xmlns": Namespace.receipts, "id": messageID])]
        )
        sendCounted(stanza)
    }

    /// XEP-0333. Send a chat marker (`received`, `displayed`, `acknowledged`) for `messageID`.
    public func sendChatMarker(_ kind: ChatMarkerEvent.Kind, for messageID: String, to jid: String) {
        guard !messageID.isEmpty else { return }
        let stanza = Stanza(
            "message",
            ["to": jid, "type": "chat", "id": UUID().uuidString],
            children: [Stanza(kind.rawValue, ["xmlns": Namespace.chatMarkers, "id": messageID])]
        )
        sendCounted(stanza)
    }

    /// XEP-0444. Publish the sender's complete reaction set for `messageID`.
    /// Pass an empty array to clear all reactions on that message.
    public func sendReactions(_ emojis: [String], to messageID: String, peer jid: String) {
        guard !messageID.isEmpty else { return }
        let reactionChildren = emojis.map { Stanza("reaction", text: $0) }
        let stanza = Stanza(
            "message",
            ["to": jid, "type": "chat", "id": UUID().uuidString],
            children: [
                Stanza("reactions", ["xmlns": Namespace.reactions, "id": messageID], children: reactionChildren),
                Stanza("store", ["xmlns": "urn:xmpp:hints"]),
            ]
        )
        sendCounted(stanza)
        requestAcknowledgement()
    }

    /// XEP-0424. Retract a previously sent message by its origin/stanza ID.
    public func retractMessage(_ messageID: String, to jid: String) {
        guard !messageID.isEmpty else { return }
        let stanza = Stanza(
            "message",
            ["to": jid, "type": "chat", "id": UUID().uuidString],
            children: [
                Stanza("retract", ["xmlns": Namespace.retract, "id": messageID]),
                Stanza("store", ["xmlns": "urn:xmpp:hints"]),
            ]
        )
        sendCounted(stanza)
        requestAcknowledgement()
    }

    /// XEP-0313 + XEP-0059. Query Message Archive Management for a page of archived entries
    /// (messages, reactions, and retractions in server order).
    /// Pass `jid` to filter to one conversation, `before` (the `firstID` of the previous page)
    /// to paginate backward, or `after` (the `lastID` of the previous page) to paginate forward.
    /// When both `before` and `after` are `nil`, fetches the most recent page (`<before/>`).
    public func fetchArchive(
        with jid: String? = nil,
        before: String? = nil,
        after: String? = nil,
        limit: Int = 50
    ) async throws -> ArchivePage {
        let queryID = UUID().uuidString
        let iqID = UUID().uuidString
        mamCollectors[queryID] = []
        mamQueryForIQ[iqID] = queryID
        defer {
            mamCollectors.removeValue(forKey: queryID)
            mamQueryForIQ.removeValue(forKey: iqID)
            completedMAM.removeValue(forKey: queryID)
        }

        let query = Self.buildArchiveQuery(queryID: queryID, jid: jid, before: before, after: after, limit: limit)
        sendCounted(Stanza("iq", ["type": "set", "id": iqID], children: [query]))
        let reply = try await waitForIQ(id: iqID)
        let collected = completedMAM.removeValue(forKey: queryID)
            ?? mamCollectors.removeValue(forKey: queryID)
            ?? []
        return Self.parseArchiveFin(reply, entries: collected)
    }

    static func buildArchiveQuery(
        queryID: String,
        jid: String? = nil,
        before: String? = nil,
        after: String? = nil,
        limit: Int = 50
    ) -> Stanza {
        let clampedLimit = max(1, min(limit, 200))
        var formFields: [Stanza] = [
            Stanza("field", ["var": "FORM_TYPE", "type": "hidden"], children: [Stanza("value", text: Namespace.mam)]),
        ]
        if let jid, !jid.isEmpty {
            formFields.append(Stanza("field", ["var": "with"], children: [Stanza("value", text: jid)]))
        }
        var rsmChildren: [Stanza] = [Stanza("max", text: String(clampedLimit))]
        if let after, !after.isEmpty {
            rsmChildren.append(Stanza("after", text: after))
        } else if let before, !before.isEmpty {
            rsmChildren.append(Stanza("before", text: before))
        } else {
            rsmChildren.append(Stanza("before"))
        }
        return Stanza("query", ["xmlns": Namespace.mam, "queryid": queryID], children: [
            Stanza("x", ["xmlns": Namespace.dataForms, "type": "submit"], children: formFields),
            Stanza("set", ["xmlns": Namespace.rsm], children: rsmChildren),
        ])
    }

    static func parseArchiveFin(_ iq: Stanza, entries: [ArchiveEntry]) -> ArchivePage {
        let fin = iq.child("fin", xmlns: Namespace.mam)
        let rsm = fin?.child("set", xmlns: Namespace.rsm)
        let firstID = rsm?.childText("first")
        let lastID = rsm?.childText("last")
        let isComplete = fin?["complete"] == "true" || fin?["complete"] == "1"
        return ArchivePage(entries: entries, firstID: firstID, lastID: lastID, isComplete: isComplete)
    }

    /// Unwrap an XEP-0313 MAM `<result>` message after verifying the outer `from`
    /// is either omitted or our own bare JID (XEP-0313 §4.1.2).
    static func unwrapMAMResult(_ element: Stanza, ourBareJID: String) -> (queryID: String, entry: ArchiveEntry)? {
        guard let result = element.child("result", xmlns: Namespace.mam),
              let queryID = result["queryid"], !queryID.isEmpty else { return nil }
        if let from = element.from, !from.isEmpty {
            let bareFrom = from.split(separator: "/").first.map(String.init) ?? from
            guard bareFrom.lowercased() == ourBareJID.lowercased() else { return nil }
        }
        guard let forwarded = result.child("forwarded", xmlns: Namespace.forward),
              let inner = forwarded.child("message"),
              inner.type != "error" else { return nil }
        // Skip OMEMO / EME encrypted archive copies so MAM never injects plaintext fallback
        // placeholders or races with live/offline OMEMO decryption.
        if inner.child("encrypted", xmlns: Namespace.omemo) != nil
            || inner.child("encryption", xmlns: "urn:xmpp:eme:0") != nil {
            return nil
        }
        if let retraction = parseRetraction(inner, ourBareJID: ourBareJID) {
            return (queryID, .retraction(retraction))
        }
        if let reaction = parseReaction(inner, ourBareJID: ourBareJID) {
            return (queryID, .reaction(reaction))
        }
        let stamp = forwarded.child("delay")?["stamp"].flatMap(Message.parseISO8601)
        guard let message = Message(from: inner, ourBareJID: ourBareJID, overrideTimestamp: stamp, archiveID: result["id"]) else {
            return nil
        }
        return (queryID, .message(message))
    }

    static func parseChatState(_ element: Stanza, ourBareJID: String) -> ChatStateEvent? {
        guard element.type != "error", let from = element.from, !from.isEmpty else { return nil }
        let bare = from.split(separator: "/").first.map(String.init) ?? from
        guard bare != ourBareJID else { return nil }
        for state in ChatState.allCases {
            if element.child(state.rawValue, xmlns: Namespace.chatStates) != nil {
                return ChatStateEvent(jid: bare, state: state)
            }
        }
        return nil
    }

    static func parseReceipt(_ element: Stanza, ourBareJID: String) -> ReceiptEvent? {
        guard element.type != "error", let from = element.from, !from.isEmpty,
              let received = element.child("received", xmlns: Namespace.receipts),
              let id = received["id"], !id.isEmpty else { return nil }
        let bare = from.split(separator: "/").first.map(String.init) ?? from
        guard bare != ourBareJID else { return nil }
        return ReceiptEvent(jid: bare, messageID: id)
    }

    static func parseChatMarker(_ element: Stanza, ourBareJID: String) -> ChatMarkerEvent? {
        guard element.type != "error" else { return nil }
        let bareFrom = (element.from ?? "").split(separator: "/").first.map(String.init) ?? (element.from ?? "")
        let bareTo = (element.to ?? "").split(separator: "/").first.map(String.init) ?? (element.to ?? "")
        let isOutgoing = bareFrom == ourBareJID
        let peer = isOutgoing ? bareTo : bareFrom
        guard !peer.isEmpty else { return nil }
        for kind in [ChatMarkerEvent.Kind.received, .displayed, .acknowledged] {
            if let marker = element.child(kind.rawValue, xmlns: Namespace.chatMarkers),
               let id = marker["id"], !id.isEmpty {
                return ChatMarkerEvent(jid: peer, messageID: id, kind: kind, isOutgoing: isOutgoing)
            }
        }
        return nil
    }

    static func parseReaction(_ element: Stanza, ourBareJID: String) -> ReactionEvent? {
        guard let reactions = element.child("reactions", xmlns: Namespace.reactions),
              let targetID = reactions["id"], !targetID.isEmpty else { return nil }
        let bareFrom = (element.from ?? "").split(separator: "/").first.map(String.init) ?? (element.from ?? "")
        let bareTo = (element.to ?? "").split(separator: "/").first.map(String.init) ?? (element.to ?? "")
        let isOutgoing = bareFrom == ourBareJID
        let peer = isOutgoing ? bareTo : bareFrom
        guard !peer.isEmpty else { return nil }
        let emojis = reactions.childrenNamed("reaction").map(\.text).filter { !$0.isEmpty }
        return ReactionEvent(jid: peer, targetMessageID: targetID, emojis: emojis, isOutgoing: isOutgoing)
    }

    static func parseRetraction(_ element: Stanza, ourBareJID: String) -> RetractionEvent? {
        let targetID: String?
        if let retract = element.child("retract", xmlns: Namespace.retract), let id = retract["id"], !id.isEmpty {
            targetID = id
        } else if let applyTo = element.child("apply-to", xmlns: "urn:xmpp:fasten:0"),
                  applyTo.child("retract", xmlns: Namespace.retractLegacy) != nil,
                  let id = applyTo["id"], !id.isEmpty {
            targetID = id
        } else {
            targetID = nil
        }
        guard let targetID else { return nil }
        let bareFrom = (element.from ?? "").split(separator: "/").first.map(String.init) ?? (element.from ?? "")
        let bareTo = (element.to ?? "").split(separator: "/").first.map(String.init) ?? (element.to ?? "")
        let isOutgoing = bareFrom == ourBareJID
        let peer = isOutgoing ? bareTo : bareFrom
        guard !peer.isEmpty else { return nil }
        return RetractionEvent(jid: peer, targetMessageID: targetID, isOutgoing: isOutgoing)
    }

    /// Ask to see a contact's presence. They must accept; `pendingOut` on the
    /// roster entry is how a client shows that it is waiting.
    public func requestSubscription(to jid: String) {
        sendCounted(Stanza("presence", ["to": jid, "type": "subscribe"]))
    }

    /// Answer someone else's request.
    public func respondToSubscription(from jid: String, accept: Bool) {
        sendCounted(
            Stanza("presence", ["to": jid, "type": accept ? "subscribed" : "unsubscribed"])
        )
    }

    /// Send a stanza, keeping a copy until the server acknowledges it. Only
    /// stanzas go through here; stream management's own elements must not be
    /// counted or they desynchronise the two sides.
    func sendCounted(_ stanza: Stanza) {
        let serialised = stanza.xml
        testOnSendStanza?(stanza)
        transport.send(serialised)
        if management.isEnabled, StreamManagement.isCountable(stanza) {
            let awaitsReply = stanza.name == "iq" && (stanza.type == "get" || stanza.type == "set")
            management.countSent(serialised, request: awaitsReply ? stanza.id : nil)
        }
    }

    private func request(to jid: String, query: Stanza) async throws -> Stanza {
        try await sendIQ(type: "get", to: jid, child: query)
    }

    /// Send an IQ and await its reply. `to` nil means the server. Used by the
    /// PEP layer, which is how OMEMO publishes and fetches keys.
    func sendIQ(type: String, to jid: String? = nil, child: Stanza) async throws -> Stanza {
        let id = UUID().uuidString
        var attrs = ["type": type, "id": id]
        if let jid { attrs["to"] = jid }
        // Counted like every other stanza: an IQ the server has handled moves
        // its acknowledgement count too, and an uncounted one would make a
        // resumed session drop a stanza that never arrived.
        sendCounted(Stanza("iq", attrs, children: [child]))
        return try await waitForIQ(id: id)
    }

    /// Drop the socket the way a lost network does: no stream close, no
    /// warning to the server, which then holds the session open for its resume
    /// window. Exists because resumption is otherwise only testable by
    /// physically interrupting a network, and an untested recovery path is a
    /// recovery path that does not work.
    public func simulateConnectionLoss() {
        transport.close()
        Task { await handleTransportFailure(StreamTransport.Failure.closedByPeer) }
    }

    // MARK: staying connected

    /// The connection went away. Whether that is recoverable is the whole
    /// question, and stream management is what makes the answer "usually yes".
    private func handleTransportFailure(_ error: Error) async {
        // Waiters must fail now: something is awaiting a reply that will never
        // come, and leaving them suspended is a hang rather than an error.
        failAllWaiters(with: error)

        guard !deliberatelyClosed, !isReconnecting else { return }
        guard management.resumeToken != nil, let jid, canAuthenticateAgain(jid) else {
            emit(.disconnected(reason: error.localizedDescription))
            return
        }

        isReconnecting = true
        defer { isReconnecting = false }

        // Bounded, and it backs off: a client that retries a dead server every
        // second is a client that drains a battery and annoys an operator.
        // The ceiling matches what a server typically holds a session for.
        while reconnectAttempt < 6 {
            reconnectAttempt += 1
            emit(.reconnecting(attempt: reconnectAttempt))
            let delay = min(pow(2.0, Double(reconnectAttempt - 1)), 30)
            try? await Task.sleep(for: .seconds(delay))
            if deliberatelyClosed { return }

            do {
                try await resumeSession(jid: jid)
                reconnectAttempt = 0
                emit(.resumed)
                return
            } catch {
                continue
            }
        }

        emit(.disconnected(reason: "Could not reconnect."))
    }

    /// Whether a dropped session can sign in again without asking the user: a
    /// FAST token for this device, or a credential that may be presented more
    /// than once. A spent login token is neither.
    private func canAuthenticateAgain(_ jid: JID) -> Bool {
        if userAgent != nil, fastStore?.loadFASTToken(for: jid.bare) != nil { return true }
        return credential?.isReusable ?? false
    }

    /// Reconnect and pick the old session back up.
    ///
    /// The order is the XEP's: TLS and SASL happen again exactly as they did
    /// the first time — resumption replaces resource binding, not
    /// authentication. Getting this wrong produces a client that appears to
    /// resume and is in fact unauthenticated.
    private func resumeSession(jid: JID) async throws {
        _ = try await establish(jid: jid, purpose: .resume)
        admission.resumeAuthenticated()
        // What the signed-in stream offers now, not what the first one did.
        guard features?.firstDescendant(xmlns: Namespace.streamManagement) != nil else {
            throw Failure.unsupported("stream resumption")
        }
        supportsClientState = features?.firstDescendant(xmlns: Namespace.clientState) != nil

        guard let request = management.resumeRequest() else {
            throw Failure.unexpected("no resumable session")
        }
        transport.send(request)
        let reply = try await waitForElement { $0.xmlns == Namespace.streamManagement }

        guard reply.name == "resumed" else {
            // The server has forgotten us. Everything queued belongs to a
            // stream that no longer exists, so it is dropped rather than
            // replayed into a new one, and the caller starts over.
            management.handleFailed()
            throw Failure.unexpected("the session could not be resumed")
        }

        // Anything the server never saw has gone out again already, as
        // <resumed/> arrived (see deliver). This is the payoff: messages sent
        // into a dying connection are not silently lost.
        // Re-assert client state. A resumed session may or may not have kept
        // it, and a client that assumes "active" wakes for everything while a
        // client that assumes "inactive" goes quiet in the foreground.
        setClientState(clientState)
    }

    // MARK: stream plumbing

    private func ingest(_ data: Data) {
        do {
            for event in try parser.feed(data) {
                switch event {
                case .streamOpened:
                    break // the header carries nothing we need past features
                case let .element(element):
                    deliver(element)
                case .streamClosed:
                    emit(.disconnected(reason: "The server closed the connection."))
                    failAllWaiters(with: StreamTransport.Failure.closedByPeer)
                }
            }
        } catch {
            failAllWaiters(with: error)
        }
    }

    private func deliver(_ element: Stanza) {
        if isSecure, transport.isTLSVerified, !deliberatelyClosed,
           let bound = admission.acceptBinding(element) {
            boundJID = bound
            ourBareJID = bound.split(separator: "/").first.map(String.init) ?? bound
        }
        // The two elements that are pure bookkeeping are handled here and
        // dropped. `enabled` and `resumed` are applied here and then passed
        // on, and `failed` is passed on as it is: each is part of a
        // negotiation something is waiting for, and swallowing it deadlocks
        // the session.
        if element.xmlns == Namespace.streamManagement {
            guard admission.authenticated else { return }
            switch element.name {
            case "r":
                // The server wants to know where we are. Answering promptly is
                // what keeps its own queue from growing.
                transport.send(management.ackResponse)
                return
            case "a":
                management.acknowledge(through: UInt32(element["h"] ?? "") ?? 0)
                return
            case "enabled":
                // Applied here, in the order the elements arrived, and not
                // when the waiting negotiation next runs: a stanza in the same
                // read as <enabled/> must be counted, and so must a reply the
                // client sends to it.
                management.handleEnabled(element)
            case "resumed":
                // Likewise, and the replay goes out here too: the server's
                // resent stanzas often share the read, and a reply to one of
                // them must follow the replay rather than overtake it.
                for stanza in management.handleResumed(element) {
                    transport.send(stanza)
                }
            default:
                break
            }
        }
        // Counted before it is acted on: `h` means "received and handled", and
        // a stanza that throws on the way to a handler was still received.
        if admission.authenticated, management.isEnabled, StreamManagement.isCountable(element) {
            management.countReceived()
        }
        if element.name == "iq", let id = element.id,
           let continuation = iqContinuations.removeValue(forKey: id) {
            if let queryID = mamQueryForIQ.removeValue(forKey: id),
               let collected = mamCollectors.removeValue(forKey: queryID) {
                completedMAM[queryID] = collected
            }
            if element.type == "error" {
                let condition = element.child("error")?.children.first?.name ?? "error"
                continuation.resume(throwing: Failure.unexpected(condition))
            } else {
                continuation.resume(returning: element)
            }
            return
        }
        for (index, matches) in elementWaiters.enumerated() where matches(element) {
            let continuation = elementContinuations.remove(at: index)
            elementWaiters.remove(at: index)
            continuation.resume(returning: element)
            return
        }
        // Stream features can arrive in the same read as the element before
        // them, before anything waits for them: after SASL2 <success/>, the
        // success and the new features are often one TLS record. Kept until
        // asked for, rather than dropped as unrouted.
        if element.name.hasSuffix("features") {
            unclaimedFeatures = element
            return
        }
        route(element)
    }

    /// A carbon is a message from *our own account* wrapping a copy of a
    /// message one of our other devices sent or received. Returns the inner
    /// message, or nil if this is not a carbon.
    ///
    /// The outer `from` must be our own bare JID (XEP-0280 §11). Without that
    /// check anyone can send a message that *looks* like a carbon and have the
    /// client display it as something we said or received elsewhere - a
    /// forged conversation, complete with our name on it.
    static func unwrapCarbon(_ element: Stanza, ourBareJID: String) -> Stanza? {
        guard let wrapper = element.child("received", xmlns: Namespace.carbons)
                ?? element.child("sent", xmlns: Namespace.carbons) else { return nil }
        let from = element.from ?? ""
        let bareFrom = from.split(separator: "/").first.map(String.init) ?? from
        guard bareFrom == ourBareJID else { return nil }
        return wrapper.child("forwarded", xmlns: Namespace.forward)?.child("message")
    }

    /// Anything nobody was waiting for. This is most of the traffic in a live
    /// session: contacts coming and going, messages arriving, the server
    /// pushing roster changes.
    private func route(_ element: Stanza) {
        guard admission.authenticated, isSecure, transport.isTLSVerified, boundJID != nil else { return }
        switch element.name {
        case "message":
            guard element.type != "error" else { return }
            if element.type == "groupchat" {
                if let roomMsg = RoomMessage(from: element), joinedRooms.contains(roomMsg.roomJID) {
                    emit(.roomMessage(roomMsg))
                }
                return
            }
            if let mam = Self.unwrapMAMResult(element, ourBareJID: ourBareJID),
               mamCollectors[mam.queryID] != nil {
                mamCollectors[mam.queryID]?.append(mam.entry)
                return
            }
            let effective = Self.unwrapCarbon(element, ourBareJID: ourBareJID) ?? element
            guard effective.type != "error" else { return }
            let effectiveFrom = effective.from ?? ""
            let bareFrom = effectiveFrom.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? effectiveFrom
            let canonicalFrom = JID(bareFrom)?.bare ?? bareFrom.lowercased()
            // XEP-0045 §7.5: Do not collapse MUC Private Messages into 1-to-1 chats under the bare room JID.
            if effective.child("x", xmlns: MUCNS.mucUser) != nil || joinedRooms.contains(canonicalFrom) {
                return
            }
            if effective.child("encrypted", xmlns: Namespace.omemo) != nil {
                enqueueEncryptedMessage(effective)
                return
            }
            if let retraction = Self.parseRetraction(effective, ourBareJID: ourBareJID) {
                emit(.retraction(retraction))
                return
            }
            if let reaction = Self.parseReaction(effective, ourBareJID: ourBareJID) {
                emit(.reaction(reaction))
                return
            }
            if let receipt = Self.parseReceipt(effective, ourBareJID: ourBareJID) {
                emit(.receipt(receipt))
            }
            if let marker = Self.parseChatMarker(effective, ourBareJID: ourBareJID) {
                emit(.chatMarker(marker))
            }
            if let state = Self.parseChatState(effective, ourBareJID: ourBareJID) {
                emit(.chatState(state))
            }
            if let message = Message(from: effective, ourBareJID: ourBareJID) {
                emit(.message(message))
            }
        case "presence":
            // Subscription handshakes and probes are not contact availability.
            guard element.type != "subscribe", element.type != "subscribed",
                  element.type != "unsubscribe", element.type != "unsubscribed",
                  element.type != "probe" else { return }
            if element.type == "error" {
                if let roomErr = RoomError(from: element), joinedRooms.contains(roomErr.roomJID) {
                    joinedRooms.remove(roomErr.roomJID)
                    emit(.roomError(roomErr))
                }
                return
            }
            if let roomPresence = RoomPresence(from: element) {
                // Only emit roomPresence for rooms we actually joined (prevents 1-to-1 spoofing).
                if joinedRooms.contains(roomPresence.roomJID) {
                    if roomPresence.isSelf && roomPresence.availability == .offline {
                        joinedRooms.remove(roomPresence.roomJID)
                    }
                    emit(.roomPresence(roomPresence))
                }
                return
            }
            // Do not leak MUC-namespaced presence into 1-to-1 ContactPresence.
            if element.child("x", xmlns: MUCNS.muc) != nil || element.child("x", xmlns: MUCNS.mucUser) != nil {
                return
            }
            emit(.presence(ContactPresence(from: element)))
        case "iq":
            // A roster push (RFC 6121 §2.1.6). The server sends these when the
            // roster changes anywhere, including from our other devices.
            if let item = element.child("query", xmlns: "jabber:iq:roster")?.child("item"),
               let contact = Contact(item) {
                emit(.rosterChanged(contact))
                if let id = element.id {
                    sendCounted(Stanza("iq", ["type": "result", "id": id]))
                }
            }
        default:
            break
        }
    }

    private func waitForElement(
        _ matches: @escaping (Stanza) -> Bool
    ) async throws -> Stanza {
        try await withCheckedThrowingContinuation { continuation in
            elementWaiters.append(matches)
            elementContinuations.append(continuation)
        }
    }

    func testDeliverIQReply(_ element: Stanza) {
        guard let id = element.id, let continuation = iqContinuations.removeValue(forKey: id) else { return }
        if element.type == "error" {
            continuation.resume(throwing: Failure.unexpected(element.xml))
        } else {
            continuation.resume(returning: element)
        }
    }

    func testSetSendObserver(_ handler: ((Stanza) -> Void)?) {
        testOnSendStanza = handler
    }

    private func waitForIQ(id: String) async throws -> Stanza {
        try await withCheckedThrowingContinuation { continuation in
            iqContinuations[id] = continuation
        }
    }

    private func failAllWaiters(with error: Error) {
        let waiting = elementContinuations + Array(iqContinuations.values)
        // These callers hear that their requests failed, so a resumed stream
        // must not send the requests again.
        management.withdraw(requests: Set(iqContinuations.keys))
        elementContinuations = []
        elementWaiters = []
        iqContinuations = [:]
        mamCollectors = [:]
        mamQueryForIQ = [:]
        for continuation in waiting { continuation.resume(throwing: error) }
    }
}

/// The binding response opens admission synchronously in parser order, before
/// an async IQ waiter resumes. This keeps a coalesced following message.
struct SessionAdmission {
    private var binding: (id: String, account: String)?
    private(set) var authenticated = false

    mutating func reset() { binding = nil; authenticated = false }
    mutating func beginBinding(id: String, account: String) { binding = (id, account); authenticated = false }
    mutating func cancelBinding() { binding = nil }
    mutating func resumeAuthenticated() { authenticated = true }

    mutating func acceptBinding(_ reply: Stanza) -> String? {
        guard let binding, reply.name == "iq", reply.type == "result", reply.id == binding.id,
              let bound = reply.child("bind", xmlns: "urn:ietf:params:xml:ns:xmpp-bind")?.childText("jid"),
              let bare = bound.split(separator: "/").first.map(String.init),
              JID(bare)?.bare == binding.account else { return nil }
        self.binding = nil
        authenticated = true
        return bound
    }
}

/// A bare JID. Resource is assigned by the server during binding.
public struct JID: Hashable, Sendable, CustomStringConvertible {
    public let local: String
    public let domain: String

    /// The account, as one canonical string: both parts lowercased, as
    /// RFC 7622 compares them (case-mapped localpart, case-insensitive
    /// domain), and a final dot dropped from the domain (RFC 7622 §3.2).
    /// FAST tokens are kept under this key, so `Juliet@Capulet.lit` and
    /// `juliet@capulet.lit.` find the same token.
    public var bare: String {
        let host = domain.hasSuffix(".") ? String(domain.dropLast()) : domain
        return "\(local.lowercased())@\(host.lowercased())"
    }
    public var description: String { bare }

    public init?(_ raw: String) {
        let parts = raw.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, !parts[1].isEmpty else { return nil }
        local = String(parts[0])
        domain = String(parts[1])
    }
}
