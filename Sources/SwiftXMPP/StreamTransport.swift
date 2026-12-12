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

/// The socket underneath an XMPP stream.
///
/// Uses CFStream rather than Network.framework for one reason: STARTTLS.
/// `NWConnection` fixes its security parameters when the connection is created
/// and cannot upgrade an established plaintext connection, but RFC 6120 §5
/// negotiation is exactly that upgrade, and it is what nearly every server
/// offers on 5222. CFStream can enable TLS on a live socket.
///
/// Certificates are validated by the system. A client that talks to servers run
/// by strangers has to verify them: accepting an unverified certificate exposes
/// the whole session, the SASL exchange included, to anyone on the path. It is
/// a common shortcut in clients built against a single known server, and it
/// does not survive contact with a generic one.
final class StreamTransport: NSObject, StreamDelegate {
    enum Failure: Error, LocalizedError {
        case cannotConnect(host: String, port: Int)
        case tlsFailed
        case closedByPeer

        var errorDescription: String? {
            switch self {
            case let .cannotConnect(host, port): "Could not reach \(host) on port \(port)."
            case .tlsFailed: "The server's TLS certificate could not be verified."
            case .closedByPeer: "The server closed the connection."
            }
        }
    }

    /// SHA-256 of a certificate to accept in addition to the system's anchors.
    ///
    /// Self-hosted XMPP servers commonly use a private CA, so pinning is a real
    /// feature rather than a test hook. It is deliberately a single explicit
    /// certificate and not a blanket "trust anything" switch: the caller has to
    /// name what it is trusting.
    var pinnedCertificateSHA256: String?

    /// The name the server's certificate must carry: the JID's domain
    /// (RFC 6120 §13.7.2.1, RFC 9525). Not the host the socket went to, which
    /// may be an SRV target, a hosting provider or an address; left to
    /// itself CFStream would check that instead, and a certificate for the
    /// wrong service would pass.
    var peerName: String?

    /// DER certificates of CAs to trust in addition to the system's, for a
    /// server under a private CA. Unlike a pin, the certificate must still
    /// name `peerName` and be valid; only the anchor is added.
    var trustedCertificates: [Data] = []

    /// Custom anchors/pins replace CFStream's automatic trust decision.
    private var usesCustomTrust: Bool {
        pinnedCertificateSHA256 != nil || !trustedCertificates.isEmpty
    }

    private var input: InputStream?
    private var output: OutputStream?
    private var pending = Data()
    private let closingLock = NSLock()
    private var finishing: UUID?
    private let queue = DispatchQueue(label: "xmpp.transport")
    private var thread: Thread?

    /// Bytes from the server. Called on the transport's own queue.
    var onBytes: ((Data) -> Void)?
    var onError: ((Error) -> Void)?

    private var continuation: CheckedContinuation<Void, Error>?

    func connect(host: String, port: Int, directTLS: Bool) async throws {
        // A port comes from the caller's settings; outside this range
        // `UInt32(port)` below would trap instead of failing.
        guard (1...65535).contains(port) else { throw Failure.cannotConnect(host: host, port: port) }
        closingLock.withLock { finishing = nil }
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let thread = Thread { [weak self] in
                guard let self else { return }
                var readStream: Unmanaged<CFReadStream>?
                var writeStream: Unmanaged<CFWriteStream>?
                CFStreamCreatePairWithSocketToHost(
                    nil, host as CFString, UInt32(port), &readStream, &writeStream
                )
                guard let input = readStream?.takeRetainedValue() as InputStream?,
                      let output = writeStream?.takeRetainedValue() as OutputStream? else {
                    self.finish(.failure(Failure.cannotConnect(host: host, port: port)))
                    return
                }
                self.input = input
                self.output = output
                input.delegate = self
                output.delegate = self
                input.schedule(in: .current, forMode: .default)
                output.schedule(in: .current, forMode: .default)
                if directTLS {
                    do { try self.enableTLS() }
                    catch { self.finish(.failure(error)); self.close(); return }
                }
                input.open()
                output.open()
                while !Thread.current.isCancelled,
                      RunLoop.current.run(mode: .default, before: .distantFuture) {}
            }
            thread.name = "xmpp.transport"
            self.thread = thread
            thread.start()
        }
    }

    /// STARTTLS: turn on TLS over the already-open socket. The caller restarts
    /// the XMPP stream afterwards, as RFC 6120 §5.4.3.3 requires.
    func startTLS() throws {
        try enableTLS()
    }

    private let tlsLock = NSLock()
    private var tlsState = (enabled: false, verified: false)
    private var tlsEnabled: Bool {
        get { tlsLock.withLock { tlsState.enabled } }
        set { tlsLock.withLock { tlsState.enabled = newValue } }
    }
    private var verifiedPeer: Bool {
        get { tlsLock.withLock { tlsState.verified } }
        set { tlsLock.withLock { tlsState.verified = newValue } }
    }
    var isTLSVerified: Bool { tlsLock.withLock { tlsState.enabled && tlsState.verified } }

    private func enableTLS() throws {
        // Once STARTTLS begins, both directions wait for verified peer evidence.
        tlsEnabled = true
        var settings: [String: Any] = [
            kCFStreamSSLLevel as String: kCFStreamSocketSecurityLevelNegotiatedSSL,
        ]
        if let peerName {
            settings[kCFStreamSSLPeerName as String] = peerName
        }
        if usesCustomTrust {
            // Take validation into our own hands so the pin or the extra
            // anchors can be applied; the full check is then `checkPeer`
            // below, and nothing is written until it has passed.
            settings[kCFStreamSSLValidatesCertificateChain as String] = false
        }
        let key = Stream.PropertyKey(rawValue: kCFStreamPropertySSLSettings as String)
        let inputAccepted = input?.setProperty(settings, forKey: key) ?? false
        let outputAccepted = output?.setProperty(settings, forKey: key) ?? false
        // Paired streams may accept the shared settings only on the first call.
        guard inputAccepted || outputAccepted else { failTLS(); throw Failure.tlsFailed }
    }

    func send(_ text: String) {
        closingLock.withLock {
            guard finishing == nil else { return }
            queue.async { [weak self] in
                guard let self else { return }
                self.pending.append(Data(text.utf8))
                self.flush()
            }
        }
    }

    /// Drain a final stream close before dropping the socket. An immediate
    /// close after send() discards its queued bytes and leaves a resumable
    /// session on the server. An independent one-second fallback requests
    /// closure even if the writer stalls.
    func finish(_ text: String) {
        closingLock.withLock {
            guard finishing == nil else { return }
            let id = UUID()
            finishing = id
            DispatchQueue.global().asyncAfter(deadline: .now() + 1) {
                self.close(ifFinishing: id)
            }
            queue.async {
                self.pending.append(Data(text.utf8))
                self.flush()
            }
        }
    }

    func close() {
        close(ifFinishing: nil)
    }

    private func close(ifFinishing id: UUID?) {
        closingLock.lock()
        defer { closingLock.unlock() }
        if let id, finishing != id { return }
        finishing = UUID() // Reject late writes until a new connection starts.
        input?.close()
        output?.close()
        thread?.cancel()
        thread = nil
        tlsEnabled = false
        verifiedPeer = false
        queue.async { [weak self] in self?.pending.removeAll() }
    }

    private func flush() {
        guard let output, output.hasSpaceAvailable, !pending.isEmpty else { return }
        // Hold everything back until the TLS peer has been checked: the first thing
        // written after STARTTLS names the account, and what follows is the
        // credential.
        if tlsEnabled, !verifiedPeer {
            switch checkPeer(on: output) {
            case .notYet: return
            case .trusted: break
            case .rejected:
                failTLS()
                return
            }
        }
        let written = pending.withUnsafeBytes { buffer -> Int in
            guard let base = buffer.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            return output.write(base, maxLength: pending.count)
        }
        if written > 0 { pending.removeFirst(written) }
        // CFStream accepting plaintext does not mean TLS has transmitted its
        // buffered record. Keep the socket open for the peer's stream close;
        // finish() has an independent fallback if no answer arrives.
    }

    enum PeerCheck { case notYet, trusted, rejected }

    /// Check the TLS peer explicitly: a chain to a
    /// system or added anchor that names `peerName`, or exactly the pinned
    /// certificate. A pin names one certificate outright, so it stands in for
    /// the whole check, as it always has.
    func checkPeer(on stream: Stream) -> PeerCheck {
        guard let trust = stream.property(
            forKey: .init(rawValue: kCFStreamPropertySSLPeerTrust as String)
        ) else {
            // The handshake has not finished yet.
            return .notYet
        }
        // swiftlint:disable:next force_cast
        let secTrust = trust as! SecTrust
        SecTrustSetPolicies(secTrust, SecPolicyCreateSSL(true, peerName as CFString?))
        if !trustedCertificates.isEmpty {
            let anchors = trustedCertificates.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
            SecTrustSetAnchorCertificates(secTrust, anchors as CFArray)
            // Added to the system's anchors, not instead of them.
            SecTrustSetAnchorCertificatesOnly(secTrust, false)
        }
        if SecTrustEvaluateWithError(secTrust, nil) {
            verifiedPeer = true
            return .trusted
        }
        guard let pin = pinnedCertificateSHA256,
              let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate],
              let leaf = chain.first else { return .rejected }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        verifiedPeer = digest == pin
        return verifiedPeer ? .trusted : .rejected
    }

    private func failTLS() {
        finish(.failure(Failure.tlsFailed))
        onError?(Failure.tlsFailed)
        close()
    }

    private func finish(_ result: Result<Void, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        continuation.resume(with: result)
    }

    // MARK: StreamDelegate

    func stream(_ stream: Stream, handle event: Stream.Event) {
        switch event {
        case .openCompleted:
            if stream === output { finish(.success(())) }
        case .hasBytesAvailable:
            guard let input, stream === input else { return }
            // Only meaningful once TLS is on: before STARTTLS there is no peer
            // to verify, and the stream features arrive in the clear by design.
            if tlsEnabled, !verifiedPeer {
                switch checkPeer(on: stream) {
                case .trusted: break
                case .rejected:
                    failTLS()
                    return
                case .notYet:
                    // Bytes before a finished handshake cannot be read as
                    // application data anyway; CFStream reports again.
                    return
                }
            }
            var chunk = [UInt8](repeating: 0, count: 4096)
            let read = input.read(&chunk, maxLength: chunk.count)
            if read > 0 { onBytes?(Data(chunk[0..<read])) }
        case .hasSpaceAvailable:
            queue.async { [weak self] in self?.flush() }
        case .errorOccurred:
            let error = stream.streamError ?? Failure.cannotConnect(host: "", port: 0)
            finish(.failure(error))
            onError?(error)
        case .endEncountered:
            finish(.failure(Failure.closedByPeer))
            if closingLock.withLock({ finishing != nil }) { close() }
            onError?(Failure.closedByPeer)
        default:
            break
        }
    }
}
