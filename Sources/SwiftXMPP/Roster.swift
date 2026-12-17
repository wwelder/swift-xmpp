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
// for more details. You should have received a copy of the LICENSE file.
//

import Foundation

/// One entry in the roster (RFC 6121 §2).
public struct Contact: Identifiable, Equatable, Sendable {
    /// The bare JID, which is also the identity: a roster has one entry per
    /// contact regardless of how many devices they connect from.
    public let jid: String
    public var name: String?
    public var groups: [String]

    /// The subscription state. This is the part of a roster that surprises
    /// people: seeing someone's presence and them seeing yours are separate
    /// permissions, and a contact can be in the roster with neither.
    public var subscription: Subscription
    /// We have asked them and they have not answered yet.
    public var pendingOut: Bool

    public var id: String { jid }

    /// The name to show. Falls back to the JID's local part rather than the
    /// full JID, because a list of full JIDs is unreadable.
    public var displayName: String {
        if let name, !name.isEmpty { return name }
        return jid.split(separator: "@").first.map(String.init) ?? jid
    }

    public enum Subscription: String, Sendable {
        /// Neither of us sees the other.
        case none
        /// They see us; we do not see them.
        case from
        /// We see them; they do not see us.
        case to
        /// Both.
        case both
        /// The server is telling us to drop this entry.
        case remove
    }

    init?(_ item: Stanza) {
        guard let jid = item["jid"] else { return nil }
        self.jid = jid
        name = item["name"]
        groups = item.childrenNamed("group").map(\.text)
        subscription = Subscription(rawValue: item["subscription"] ?? "none") ?? .none
        pendingOut = item["ask"] == "subscribe"
    }

    /// Build a contact directly — for SwiftUI previews, tests, and demo data
    /// that does not come from a roster stanza.
    public init(jid: String, name: String? = nil, groups: [String] = [],
                subscription: Subscription = .both, pendingOut: Bool = false) {
        self.jid = jid
        self.name = name
        self.groups = groups
        self.subscription = subscription
        self.pendingOut = pendingOut
    }
}

/// Presence of a contact, reduced to what a client actually shows.
public struct ContactPresence: Equatable, Sendable {
    public enum Availability: String, Sendable {
        case offline, online, away, extendedAway = "xa", doNotDisturb = "dnd", chat
    }

    public let jid: String
    /// The sender's JID resource, when present, so callers can aggregate presence
    /// across a contact's multiple connected devices.
    public let resource: String?
    public let availability: Availability
    /// The free-text status line, if the contact set one.
    public let status: String?

    public init(jid: String, resource: String? = nil, availability: Availability, status: String? = nil) {
        self.jid = jid
        self.resource = resource
        self.availability = availability
        self.status = status
    }

    init(from stanza: Stanza) {
        let raw = stanza.from ?? ""
        if let slash = raw.firstIndex(of: "/") {
            jid = String(raw[..<slash])
            let res = String(raw[raw.index(after: slash)...])
            resource = res.isEmpty ? nil : res
        } else {
            jid = raw
            resource = nil
        }
        status = stanza.childText("status")
        if stanza.type == "unavailable" {
            availability = .offline
        } else {
            availability = Availability(rawValue: stanza.childText("show") ?? "") ?? .online
        }
    }
}

/// XEP-0085 chat state notification.
public enum ChatState: String, CaseIterable, Equatable, Sendable {
    case active, composing, paused, inactive, gone
}

/// Incoming XEP-0085 chat state event for a bare JID.
public struct ChatStateEvent: Equatable, Sendable {
    public let jid: String
    public let state: ChatState

    public init(jid: String, state: ChatState) {
        self.jid = jid
        self.state = state
    }
}

/// Incoming XEP-0184 message delivery receipt.
public struct ReceiptEvent: Equatable, Sendable {
    public let jid: String
    public let messageID: String

    public init(jid: String, messageID: String) {
        self.jid = jid
        self.messageID = messageID
    }
}

/// XEP-0333 chat marker (incoming from a peer, or outgoing carbon from another device).
public struct ChatMarkerEvent: Equatable, Sendable {
    public enum Kind: String, Equatable, Sendable {
        case received, displayed, acknowledged
    }

    public let jid: String
    public let messageID: String
    public let kind: Kind
    public let isOutgoing: Bool

    public init(jid: String, messageID: String, kind: Kind, isOutgoing: Bool = false) {
        self.jid = jid
        self.messageID = messageID
        self.kind = kind
        self.isOutgoing = isOutgoing
    }
}

/// XEP-0444 message reactions update (replaces the sender's reaction set for `targetMessageID`).
public struct ReactionEvent: Equatable, Sendable {
    public let jid: String
    public let targetMessageID: String
    public let emojis: [String]
    public let isOutgoing: Bool

    public init(jid: String, targetMessageID: String, emojis: [String], isOutgoing: Bool) {
        self.jid = jid
        self.targetMessageID = targetMessageID
        self.emojis = emojis
        self.isOutgoing = isOutgoing
    }
}

/// XEP-0424 message retraction.
public struct RetractionEvent: Equatable, Sendable {
    public let jid: String
    public let targetMessageID: String
    public let isOutgoing: Bool

    public init(jid: String, targetMessageID: String, isOutgoing: Bool) {
        self.jid = jid
        self.targetMessageID = targetMessageID
        self.isOutgoing = isOutgoing
    }
}

/// One ordered item returned inside an XEP-0313 MAM archive page.
public enum ArchiveEntry: Equatable, Sendable {
    case message(Message)
    case reaction(ReactionEvent)
    case retraction(RetractionEvent)
}

/// One page of XEP-0313 Message Archive Management results (with XEP-0059 RSM cursors).
public struct ArchivePage: Equatable, Sendable {
    public let entries: [ArchiveEntry]
    public let firstID: String?
    public let lastID: String?
    public let isComplete: Bool

    /// Convenience view containing only the `.message` entries in archive order.
    public var messages: [Message] {
        entries.compactMap {
            if case let .message(message) = $0 { return message }
            return nil
        }
    }

    public init(entries: [ArchiveEntry], firstID: String?, lastID: String?, isComplete: Bool) {
        self.entries = entries
        self.firstID = firstID
        self.lastID = lastID
        self.isComplete = isComplete
    }
}

/// A received or sent message.
public struct Message: Identifiable, Equatable, Sendable {
    public let id: String
    /// Bare JID of the other party, whichever direction this went.
    public let counterpart: String
    /// Original `from` JID (including resource when present) for directing receipts/markers.
    public let senderFullJID: String?
    public let body: String
    public let isOutgoing: Bool
    public let timestamp: Date
    /// XEP-0359 `<origin-id/>` when present.
    public let originID: String?
    /// XEP-0359 `<stanza-id/>` assigned by our account's archive (or MAM `<result id="..."/>`).
    public let stanzaID: String?
    /// XEP-0461 `<reply id="..."/>` target message ID when present.
    public let replyToID: String?
    /// XEP-0308 `<replace id="..."/>` target message ID when this is a correction.
    public let replacesID: String?
    /// XEP-0066 `<x xmlns="jabber:x:oob"><url>...</url></x>` attachment URLs.
    public let oobURLs: [String]
    /// True when the sender included an XEP-0184 `<request xmlns="urn:xmpp:receipts"/>`.
    public let requestsReceipt: Bool
    /// True when the sender included an XEP-0333 `<markable xmlns="urn:xmpp:chat-markers:0"/>`.
    public let isMarkable: Bool
    /// True when this message was sent or decrypted with OMEMO end-to-end encryption.
    public let isEncrypted: Bool
    /// RFC 6121 `<thread>` identifier when present.
    public let threadID: String?
    /// XEP-0382 `<spoiler xmlns="urn:xmpp:spoiler:0"/>` flag.
    public let isSpoiler: Bool
    /// Optional XEP-0382 spoiler hint text.
    public let spoilerHint: String?

    public init(
        id: String,
        counterpart: String,
        senderFullJID: String? = nil,
        body: String,
        isOutgoing: Bool,
        timestamp: Date,
        originID: String? = nil,
        stanzaID: String? = nil,
        replyToID: String? = nil,
        replacesID: String? = nil,
        oobURLs: [String] = [],
        requestsReceipt: Bool = false,
        isMarkable: Bool = false,
        isEncrypted: Bool = false,
        threadID: String? = nil,
        isSpoiler: Bool = false,
        spoilerHint: String? = nil
    ) {
        self.id = id
        self.counterpart = counterpart
        self.senderFullJID = senderFullJID
        self.body = body
        self.isOutgoing = isOutgoing
        self.timestamp = timestamp
        self.originID = originID
        self.stanzaID = stanzaID
        self.replyToID = replyToID
        self.replacesID = replacesID
        self.oobURLs = oobURLs
        self.requestsReceipt = requestsReceipt
        self.isMarkable = isMarkable
        self.isEncrypted = isEncrypted
        self.threadID = threadID
        self.isSpoiler = isSpoiler
        self.spoilerHint = spoilerHint
    }

    init?(from stanza: Stanza, ourBareJID: String, overrideTimestamp: Date? = nil, archiveID: String? = nil) {
        let parsedOOB = stanza.childrenNamed("x", xmlns: "jabber:x:oob")
            .compactMap { $0.childText("url")?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let rawBody = stanza.childText("body") ?? ""
        // Accept either a non-empty body or a valid XEP-0066 OOB attachment URL.
        guard !rawBody.isEmpty || !parsedOOB.isEmpty else { return nil }

        let from = stanza.from ?? ""
        let bareFrom = from.split(separator: "/").first.map(String.init) ?? from
        let to = stanza.to ?? ""
        let bareTo = to.split(separator: "/").first.map(String.init) ?? to

        isOutgoing = bareFrom == ourBareJID
        counterpart = isOutgoing ? bareTo : bareFrom
        senderFullJID = from.isEmpty ? nil : from
        body = rawBody.isEmpty ? (parsedOOB.first ?? "") : rawBody

        func nonEmpty(_ raw: String?) -> String? {
            guard let raw, !raw.isEmpty else { return nil }
            return raw
        }
        let parsedOriginID = nonEmpty(stanza.child("origin-id", xmlns: "urn:xmpp:sid:0")?["id"])
        let ownArchiveStanzaID = stanza.childrenNamed("stanza-id", xmlns: "urn:xmpp:sid:0")
            .first(where: { $0["by"] == ourBareJID && !($0["id"] ?? "").isEmpty })?["id"]
        originID = parsedOriginID
        stanzaID = nonEmpty(archiveID) ?? ownArchiveStanzaID
        id = nonEmpty(stanza.id) ?? parsedOriginID ?? stanzaID ?? UUID().uuidString

        replyToID = nonEmpty(stanza.child("reply", xmlns: "urn:xmpp:reply:0")?["id"])
        replacesID = nonEmpty(stanza.child("replace", xmlns: "urn:xmpp:message-correct:0")?["id"])
        oobURLs = parsedOOB
        requestsReceipt = stanza.child("request", xmlns: "urn:xmpp:receipts") != nil
        isMarkable = stanza.child("markable", xmlns: "urn:xmpp:chat-markers:0") != nil
        isEncrypted = false
        threadID = nonEmpty(stanza.childText("thread")?.trimmingCharacters(in: .whitespacesAndNewlines))
        if let spoilerEl = stanza.child("spoiler", xmlns: "urn:xmpp:spoiler:0") {
            isSpoiler = true
            let trimmedHint = spoilerEl.text.trimmingCharacters(in: .whitespacesAndNewlines)
            spoilerHint = trimmedHint.isEmpty ? nil : trimmedHint
        } else {
            isSpoiler = false
            spoilerHint = nil
        }

        if let overrideTimestamp {
            timestamp = overrideTimestamp
        } else if let stamp = stanza.child("delay")?["stamp"] {
            timestamp = Self.parseISO8601(stamp) ?? Date()
        } else {
            timestamp = Date()
        }
    }

    static func parseISO8601(_ value: String) -> Date? {
        let withFractional = ISO8601DateFormatter()
        withFractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFractional.date(from: value) { return date }
        return ISO8601DateFormatter().date(from: value)
    }
}
