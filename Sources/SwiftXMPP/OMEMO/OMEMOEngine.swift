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

/// Ties the OMEMO pieces into two operations: encrypt a body for a contact's
/// devices, and decrypt an `<encrypted>` element from one. Everything below
/// this — X3DH, the ratchet, the wire shapes — is stateless machinery; the
/// engine is where the state lives: our own keys, and one ratchet session per
/// remote device.
///
/// It is deliberately transport-agnostic. It turns plaintext into an
/// `EncryptedElement.Message` and back, and asks its delegate for bundles it
/// does not have; how those travel over XMPP is the session's job. That seam is
/// what lets the whole thing be tested by wiring two engines to each other with
/// no server at all.
public protocol OMEMOBundleSource: AnyObject {
    /// Fetch a device's prekey bundle. Called when we must start a session with
    /// a device we have not encrypted to before.
    func bundle(for jid: String, deviceID: UInt32) async throws -> OMEMOBundle
    /// The device ids a contact has published.
    func deviceIDs(for jid: String) async throws -> [UInt32]
}

public actor OMEMOEngine {
    /// Our long-term identity, and this installation's device id. The device id
    /// is random and published in our device list; a JID is one person across
    /// many of these.
    private let identity: IdentityKey
    public nonisolated let deviceID: UInt32

    /// Our own prekeys, kept so we can answer an incoming PreKeySignalMessage.
    private let signedPreKey: Curve25519.KeyAgreement.PrivateKey
    private let signedPreKeyID: UInt32
    private var oneTimePreKeys: [UInt32: Curve25519.KeyAgreement.PrivateKey]

    /// One ratchet per remote device we are talking to, keyed by "jid/deviceID".
    private var sessions: [String: DoubleRatchet] = [:]

    /// Monotonically incremented on every durable state mutation so callers can
    /// reject stale out-of-order snapshots during persistence.
    private var stateRevision: UInt64 = 0

    // Strong: the bundle source is a collaborator the engine cannot work
    // without, not a delegate that may come and go. A weak reference here
    // silently nils out and turns every encrypt into a malformed-message error
    // the moment the caller stops holding the source itself.
    private var bundleSource: OMEMOBundleSource?

    public init(identity: IdentityKey = IdentityKey(), deviceID: UInt32? = nil) {
        self.identity = identity
        self.deviceID = deviceID ?? UInt32.random(in: 1...UInt32.max)
        signedPreKey = Curve25519.KeyAgreement.PrivateKey()
        signedPreKeyID = UInt32.random(in: 1...UInt32.max)
        var otks: [UInt32: Curve25519.KeyAgreement.PrivateKey] = [:]
        for _ in 0..<100 { otks[UInt32.random(in: 1...UInt32.max)] = Curve25519.KeyAgreement.PrivateKey() }
        oneTimePreKeys = otks
    }

    private struct StateSnapshot: Codable {
        let version: Int
        let deviceID: UInt32
        let identityPublicKey: Data
        let signedPreKey: Data
        let signedPreKeyID: UInt32
        let oneTimePreKeys: [UInt32: Data]
        let sessions: [String: DoubleRatchet.Snapshot]
    }

    /// Restore a previously exported engine state (signed prekey, remaining one-time
    /// prekeys, and active Double Ratchet sessions) for the same identity and device ID.
    public init(identity: IdentityKey, deviceID: UInt32, stateData: Data) throws {
        let snapshot = try JSONDecoder().decode(StateSnapshot.self, from: stateData)
        guard snapshot.version == 1,
              snapshot.deviceID == deviceID,
              snapshot.identityPublicKey == identity.publicKey,
              snapshot.signedPreKey.count == 32 else {
            throw OMEMOError.malformedMessage
        }
        self.identity = identity
        self.deviceID = deviceID
        self.signedPreKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: snapshot.signedPreKey)
        self.signedPreKeyID = snapshot.signedPreKeyID
        var otks: [UInt32: Curve25519.KeyAgreement.PrivateKey] = [:]
        for (id, raw) in snapshot.oneTimePreKeys {
            guard raw.count == 32 else { throw OMEMOError.malformedMessage }
            otks[id] = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
        }
        self.oneTimePreKeys = otks
        var restoredSessions: [String: DoubleRatchet] = [:]
        for (key, ratchetSnap) in snapshot.sessions {
            restoredSessions[key] = try DoubleRatchet(snapshot: ratchetSnap)
        }
        self.sessions = restoredSessions
    }

    /// Export signed prekey, remaining one-time prekeys, and active Double Ratchet sessions.
    public func exportState() throws -> Data {
        try exportStateWithRevision().data
    }

    /// Export state paired with its monotonic revision number for serialized persistence.
    public func exportStateWithRevision() throws -> (revision: UInt64, data: Data) {
        let snapshot = StateSnapshot(
            version: 1,
            deviceID: deviceID,
            identityPublicKey: identity.publicKey,
            signedPreKey: signedPreKey.rawRepresentation,
            signedPreKeyID: signedPreKeyID,
            oneTimePreKeys: oneTimePreKeys.mapValues(\.rawRepresentation),
            sessions: sessions.mapValues { $0.exportSnapshot() }
        )
        return (stateRevision, try JSONEncoder().encode(snapshot))
    }

    /// Replenish one-time prekeys if the pool drops below `minimum`. Returns true if
    /// new prekeys were generated and the bundle should be republished.
    public func replenishPreKeysIfNeeded(minimum: Int = 20, target: Int = 100) -> Bool {
        guard oneTimePreKeys.count < minimum, target > oneTimePreKeys.count else { return false }
        while oneTimePreKeys.count < target {
            var candidate = UInt32.random(in: 1...UInt32.max)
            while oneTimePreKeys[candidate] != nil {
                candidate = UInt32.random(in: 1...UInt32.max)
            }
            oneTimePreKeys[candidate] = Curve25519.KeyAgreement.PrivateKey()
        }
        stateRevision += 1
        return true
    }

    public func setBundleSource(_ source: OMEMOBundleSource) {
        bundleSource = source
    }

    public var identityPublicKey: Data { identity.publicKey }

    /// The 32-byte seed to persist. Restoring from it reconstructs the same
    /// identity and therefore the same published key.
    public var identitySeed: Data { identity.rawRepresentation }

    /// Our bundle to publish. The one-time prekeys are all we currently hold;
    /// each is consumed the first time a peer uses it.
    public func bundle() throws -> OMEMOBundle {
        // libsignal convention: keys carry a 0x05 DJB type byte, and the
        // signed-prekey signature covers that 33-byte serialized form. Both are
        // required for Conversations/Dino/Gajim to verify us; signing the bare
        // 32 bytes is the interop bug that looks fine in isolation.
        OMEMOBundle(
            signedPreKeyID: signedPreKeyID,
            signedPreKeyPublic: SignalWire.serialize(publicKey: signedPreKey.publicKey.rawRepresentation),
            signedPreKeySignature: try identity.sign(SignalWire.serialize(publicKey: signedPreKey.publicKey.rawRepresentation)),
            identityKey: SignalWire.serialize(publicKey: identity.publicKey),
            // Every public key in a bundle travels in libsignal network format
            // (0x05-prefixed), one-time prekeys included; a bare 32-byte prekey
            // makes real clients reject the whole bundle at parse time.
            preKeys: oneTimePreKeys.map { ($0.key, SignalWire.serialize(publicKey: $0.value.publicKey.rawRepresentation)) }
        )
    }

    // MARK: encrypting

    /// Encrypt a body for every device a contact has published, starting a
    /// session (via the peer's bundle) with any we have not met.
    /// Fetches all missing bundles before mutating any session state so partial
    /// network failures or concurrent calls never corrupt established ratchets.
    public func encrypt(_ plaintext: Data, for jid: String) async throws -> EncryptedElement.Message {
        try await encryptAndPersist(plaintext, for: jid, persist: nil)
    }

    /// Atomically encrypt for all reachable recipient devices (and optionally our own
    /// sibling devices for multi-device sent carbons), then invoke `persist` with the
    /// resulting snapshot BEFORE committing the advanced ratchets into memory.
    /// Tolerates individual stale/missing device bundles as long as at least one
    /// recipient device succeeds; throws `noRecipientDevices` if none can be encrypted to.
    /// If `persist` throws, no ratchet state is mutated and the error is rethrown.
    public func encryptAndPersist(
        _ plaintext: Data,
        for jid: String,
        ownJID: String? = nil,
        allowPartialDevices: Bool = false,
        persist: ((UInt64, Data) throws -> Void)?
    ) async throws -> EncryptedElement.Message {
        guard let source = bundleSource else { throw OMEMOError.malformedMessage }
        let canonicalJID = JID(jid)?.bare ?? jid.lowercased()
        let recipientDevices = try await source.deviceIDs(for: canonicalJID)
        guard !recipientDevices.isEmpty else { throw OMEMOError.noRecipientDevices }

        let canonicalOwn = ownJID.map { JID($0)?.bare ?? $0.lowercased() }
        var ownSiblingDevices: [UInt32] = []
        if let canonicalOwn, canonicalOwn != canonicalJID, !canonicalOwn.isEmpty {
            ownSiblingDevices = ((try? await source.deviceIDs(for: canonicalOwn)) ?? [])
                .filter { $0 != self.deviceID }
        }

        // Phase 1 (async): fetch all missing bundles without mutating any session.
        var fetchedBundles: [String: OMEMOBundle] = [:]
        for device in recipientDevices {
            let sessionKey = "\(canonicalJID)/\(device)"
            if sessions[sessionKey] == nil {
                if allowPartialDevices {
                    if let bundle = try? await source.bundle(for: canonicalJID, deviceID: device) {
                        fetchedBundles[sessionKey] = bundle
                    }
                } else {
                    fetchedBundles[sessionKey] = try await source.bundle(for: canonicalJID, deviceID: device)
                }
            }
        }
        if let canonicalOwn {
            for device in ownSiblingDevices {
                let sessionKey = "\(canonicalOwn)/\(device)"
                if sessions[sessionKey] == nil,
                   let bundle = try? await source.bundle(for: canonicalOwn, deviceID: device) {
                    fetchedBundles[sessionKey] = bundle
                }
            }
        }

        // Phase 2 (synchronous, atomic inside actor): re-check `sessions[sessionKey]`
        // in case a concurrent call initialized a session while we awaited bundles,
        // advance staged copies, persist before committing, then commit all at once.
        let (payload, iv, keyAndTag) = try EncryptedElement.encryptBody(plaintext)
        var stagedSessions = sessions
        var keys: [EncryptedElement.Key] = []
        var recipientKeyCount = 0

        func encryptForTarget(jid targetJID: String, device: UInt32, strict: Bool) throws -> Bool {
            let sessionKey = "\(targetJID)/\(device)"
            var isPreKey = false
            var preKeyContext: PreKeyContext?
            var localRatchet: DoubleRatchet

            if let existing = stagedSessions[sessionKey] {
                localRatchet = existing
            } else if let bundle = fetchedBundles[sessionKey] {
                // Always propagate cryptographic trust failures (e.g. untrustedSignedPreKey).
                let (newRatchet, ctx) = try makeOutgoingSession(with: bundle)
                localRatchet = newRatchet
                preKeyContext = ctx
                isPreKey = true
            } else {
                if strict { throw OMEMOError.malformedMessage }
                return false
            }

            let encrypted = try localRatchet.encrypt(keyAndTag)
            stagedSessions[sessionKey] = localRatchet

            let blob: Data
            if isPreKey, let ctx = preKeyContext {
                blob = PreKeySignalMessage(
                    registrationId: deviceID,
                    preKeyId: ctx.oneTimePreKeyID,
                    signedPreKeyId: ctx.signedPreKeyID,
                    baseKey: ctx.ephemeral,
                    identityKey: ctx.identity,
                    message: encrypted.ciphertext
                ).serialize()
            } else {
                blob = encrypted.ciphertext
            }
            keys.append(.init(deviceID: device, data: blob, isPreKey: isPreKey))
            return true
        }

        for device in recipientDevices {
            if try encryptForTarget(jid: canonicalJID, device: device, strict: !allowPartialDevices) {
                recipientKeyCount += 1
            }
        }
        guard recipientKeyCount > 0 else { throw OMEMOError.noRecipientDevices }

        if let canonicalOwn {
            for device in ownSiblingDevices {
                _ = try? encryptForTarget(jid: canonicalOwn, device: device, strict: false)
            }
        }

        let nextRevision = stateRevision + 1
        if let persist {
            let snapshot = StateSnapshot(
                version: 1,
                deviceID: deviceID,
                identityPublicKey: identity.publicKey,
                signedPreKey: signedPreKey.rawRepresentation,
                signedPreKeyID: signedPreKeyID,
                oneTimePreKeys: oneTimePreKeys.mapValues(\.rawRepresentation),
                sessions: stagedSessions.mapValues { $0.exportSnapshot() }
            )
            let data = try JSONEncoder().encode(snapshot)
            try persist(nextRevision, data)
        }

        sessions = stagedSessions
        stateRevision = nextRevision
        return EncryptedElement.Message(senderDeviceID: deviceID, keys: keys, payload: payload, iv: iv)
    }

    // MARK: decrypting

    /// Decrypt an `<encrypted>` message from a contact. Returns nil for a
    /// key-transport message (no body) after processing its session material,
    /// which is how a peer silently establishes or heals a session.
    /// One-time prekeys and session updates are committed only after both
    /// SignalMessage MAC verification and payload AEAD decryption succeed.
    public func decrypt(
        _ message: EncryptedElement.Message, from jid: String
    ) async throws -> Data? {
        let canonicalJID = JID(jid)?.bare ?? jid.lowercased()
        let sessionKey = "\(canonicalJID)/\(message.senderDeviceID)"

        // Find the key blob addressed to us.
        guard let ourKey = message.keys.first(where: { $0.deviceID == deviceID }) else {
            return nil
        }

        let keyAndTag: Data
        let updatedRatchet: DoubleRatchet
        var consumedPreKeyID: UInt32?

        if ourKey.isPreKey {
            let incoming = try decryptIncomingPreKeySession(preKeyData: ourKey.data)
            keyAndTag = incoming.plaintext
            updatedRatchet = incoming.ratchet
            consumedPreKeyID = incoming.consumedPreKeyID
        } else {
            guard var ratchet = sessions[sessionKey] else { throw OMEMOError.malformedMessage }
            keyAndTag = try ratchet.decrypt(
                DoubleRatchet.EncryptedMessage(
                    header: .init(ratchetKey: Data(), previousChainLength: 0, messageNumber: 0),
                    ciphertext: ourKey.data
                )
            )
            updatedRatchet = ratchet
        }

        // Verify AEAD payload BEFORE mutating `sessions` or deleting any one-time prekey.
        let decryptedBody: Data?
        if let payload = message.payload, let iv = message.iv {
            decryptedBody = try EncryptedElement.decryptBody(payload: payload, iv: iv, keyAndTag: keyAndTag)
        } else {
            decryptedBody = nil // key-transport
        }

        if let consumedPreKeyID {
            oneTimePreKeys[consumedPreKeyID] = nil
        }
        sessions[sessionKey] = updatedRatchet
        stateRevision += 1
        return decryptedBody
    }

    // MARK: sessions

    private func makeOutgoingSession(with bundle: OMEMOBundle) throws -> (DoubleRatchet, PreKeyContext) {
        let result = try X3DH.initiate(ourIdentity: identity, theirBundle: OMEMOBundle.x3dh(from: bundle))
        let ratchet = try DoubleRatchet.initiating(
            sharedSecret: result.sharedSecret,
            remoteRatchetKey: SignalWire.normalize(bundle.signedPreKeyPublic),
            selfIdentity: identity.publicKey,
            remoteIdentity: SignalWire.normalize(bundle.identityKey)
        )
        let ctx = PreKeyContext(
            ephemeral: result.ephemeralPublicKey,
            identity: identity.publicKey,
            signedPreKeyID: bundle.signedPreKeyID,
            oneTimePreKeyID: bundle.preKeys.first?.id
        )
        return (ratchet, ctx)
    }

    private func decryptIncomingPreKeySession(
        preKeyData: Data
    ) throws -> (plaintext: Data, ratchet: DoubleRatchet, consumedPreKeyID: UInt32?) {
        let preKey = try PreKeySignalMessage.parse(preKeyData)
        let otk: Curve25519.KeyAgreement.PrivateKey?
        let consumedID: UInt32?
        if let preKeyId = preKey.preKeyId {
            // When the sender referenced a specific one-time prekey, require it to still exist
            // (prevents replay of already-consumed OPKs).
            guard let found = oneTimePreKeys[preKeyId] else {
                throw OMEMOError.malformedMessage
            }
            otk = found
            consumedID = preKeyId
        } else {
            // X3DH §3.3 3-DH fallback when the bundle had no one-time prekeys left.
            otk = nil
            consumedID = nil
        }
        let secret = try X3DH.respond(
            ourIdentity: identity,
            ourSignedPreKey: signedPreKey,
            ourOneTimePreKey: otk,
            theirIdentityPublicKey: preKey.identityKey,
            theirEphemeralPublicKey: preKey.baseKey
        )
        var ratchet = DoubleRatchet.responding(
            sharedSecret: secret, ourRatchetPrivate: signedPreKey,
            selfIdentity: identity.publicKey, remoteIdentity: SignalWire.normalize(preKey.identityKey)
        )
        let plaintext = try ratchet.decrypt(
            DoubleRatchet.EncryptedMessage(
                header: .init(ratchetKey: Data(), previousChainLength: 0, messageNumber: 0),
                ciphertext: preKey.message
            )
        )
        return (plaintext, ratchet, consumedID)
    }

    private struct PreKeyContext {
        let ephemeral: Data
        let identity: Data
        let signedPreKeyID: UInt32
        let oneTimePreKeyID: UInt32?
    }
}

extension OMEMOBundle {
    /// The subset X3DH needs, taking the first available one-time prekey.
    static func x3dh(from bundle: OMEMOBundle) -> X3DH.Bundle {
        X3DH.Bundle(
            identityKey: bundle.identityKey,
            signedPreKey: bundle.signedPreKeyPublic,
            signedPreKeySignature: bundle.signedPreKeySignature,
            oneTimePreKey: bundle.preKeys.first?.publicKey
        )
    }
}
