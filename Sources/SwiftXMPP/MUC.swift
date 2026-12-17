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
// for more details.
//

import Foundation

/// XEP-0402 Bookmarks entry stored in PEP (`urn:xmpp:bookmarks:1`).
public struct RoomBookmark: Equatable, Identifiable, Sendable {
    public let jid: String
    public var name: String?
    public var nick: String?
    public var autoJoin: Bool
    public var password: String?

    public var id: String { jid }

    public init(jid: String, name: String? = nil, nick: String? = nil, autoJoin: Bool = true, password: String? = nil) {
        self.jid = jid
        self.name = name
        self.nick = nick
        self.autoJoin = autoJoin
        self.password = password
    }
}

/// XEP-0045 Multi-User Chat message (`<message type="groupchat">`).
public struct RoomMessage: Identifiable, Equatable, Sendable {
    public let id: String
    public let roomJID: String
    public let senderNick: String
    public let body: String
    public let subject: String?
    public let timestamp: Date
    public let isDelayed: Bool
    public let stanzaID: String?

    public init(
        id: String,
        roomJID: String,
        senderNick: String,
        body: String,
        subject: String? = nil,
        timestamp: Date,
        isDelayed: Bool = false,
        stanzaID: String? = nil
    ) {
        self.id = id
        self.roomJID = roomJID
        self.senderNick = senderNick
        self.body = body
        self.subject = subject
        self.timestamp = timestamp
        self.isDelayed = isDelayed
        self.stanzaID = stanzaID
    }

    init?(from stanza: Stanza) {
        guard stanza.type == "groupchat" else { return nil }
        let rawFrom = stanza.from ?? ""
        guard !rawFrom.isEmpty else { return nil }
        let room: String
        let nick: String
        if let slash = rawFrom.firstIndex(of: "/") {
            room = String(rawFrom[..<slash])
            nick = String(rawFrom[rawFrom.index(after: slash)...])
        } else {
            room = rawFrom
            nick = ""
        }
        let bodyText = stanza.childText("body") ?? ""
        let subjectText = stanza.childText("subject")
        guard !bodyText.isEmpty || subjectText != nil else { return nil }

        let archiveID = stanza.childrenNamed("stanza-id", xmlns: "urn:xmpp:sid:0")
            .first(where: { $0["by"] == room })?["id"]
        let cleanStanzaID = archiveID?.isEmpty == false ? archiveID : nil
        let cleanWireID = stanza.id?.isEmpty == false ? stanza.id : nil
        let cleanOriginID = stanza.child("origin-id", xmlns: "urn:xmpp:sid:0")?["id"]
        let nonEmptyOrigin = cleanOriginID?.isEmpty == false ? cleanOriginID : nil

        self.roomJID = room
        self.senderNick = nick
        self.body = bodyText
        self.subject = subjectText
        self.stanzaID = cleanStanzaID
        self.id = cleanWireID ?? nonEmptyOrigin ?? cleanStanzaID ?? UUID().uuidString

        if let stamp = stanza.child("delay")?["stamp"], let parsed = Message.parseISO8601(stamp) {
            self.timestamp = parsed
            self.isDelayed = true
        } else {
            self.timestamp = Date()
            self.isDelayed = false
        }
    }
}

/// XEP-0045 occupant presence inside a Multi-User Chat room.
public struct RoomPresence: Equatable, Sendable {
    public let roomJID: String
    public let nick: String
    public let availability: ContactPresence.Availability
    public let affiliation: String?
    public let role: String?
    /// True when the MUC server included status code `110` (self-presence).
    public let isSelf: Bool

    public init(
        roomJID: String,
        nick: String,
        availability: ContactPresence.Availability,
        affiliation: String? = nil,
        role: String? = nil,
        isSelf: Bool = false
    ) {
        self.roomJID = roomJID
        self.nick = nick
        self.availability = availability
        self.affiliation = affiliation
        self.role = role
        self.isSelf = isSelf
    }

    init?(from stanza: Stanza) {
        guard let mucUser = stanza.child("x", xmlns: "http://jabber.org/protocol/muc#user") else { return nil }
        let rawFrom = stanza.from ?? ""
        guard let slash = rawFrom.firstIndex(of: "/") else { return nil }
        let room = String(rawFrom[..<slash])
        let nick = String(rawFrom[rawFrom.index(after: slash)...])
        guard !room.isEmpty, !nick.isEmpty else { return nil }

        self.roomJID = room
        self.nick = nick
        if stanza.type == "unavailable" {
            self.availability = .offline
        } else {
            self.availability = ContactPresence.Availability(rawValue: stanza.childText("show") ?? "") ?? .online
        }
        let item = mucUser.child("item")
        self.affiliation = item?["affiliation"]
        self.role = item?["role"]
        self.isSelf = mucUser.childrenNamed("status").contains { $0["code"] == "110" }
    }
}

extension XMPPSession {
    enum MUCNS {
        static let muc = "http://jabber.org/protocol/muc"
        static let mucUser = "http://jabber.org/protocol/muc#user"
        static let bookmarks = "urn:xmpp:bookmarks:1"
        static let pubsub = "http://jabber.org/protocol/pubsub"
    }

    /// XEP-0045 §7.2: Join a Multi-User Chat room with the requested nickname.
    public func joinRoom(_ roomJID: String, nickname: String, password: String? = nil, maxHistoryStanzas: Int? = 50) {
        let stanza = Self.buildJoinRoomPresence(roomJID: roomJID, nickname: nickname, password: password, maxHistoryStanzas: maxHistoryStanzas)
        sendCounted(stanza)
        requestAcknowledgement()
    }

    /// XEP-0045 §7.14: Leave a Multi-User Chat room.
    public func leaveRoom(_ roomJID: String, nickname: String) {
        let bare = roomJID.split(separator: "/", maxSplits: 1).first.map(String.init) ?? roomJID
        sendCounted(Stanza("presence", ["to": "\(bare)/\(nickname)", "type": "unavailable"]))
        requestAcknowledgement()
    }

    /// XEP-0045 §7.4: Send a message to a Multi-User Chat room. Returns the generated stanza ID.
    @discardableResult
    public func sendRoomMessage(_ body: String, to roomJID: String) -> String {
        let id = UUID().uuidString
        let bare = roomJID.split(separator: "/", maxSplits: 1).first.map(String.init) ?? roomJID
        let stanza = Stanza("message", ["to": bare, "type": "groupchat", "id": id], children: [
            Stanza("body", text: body),
            Stanza("origin-id", ["xmlns": "urn:xmpp:sid:0", "id": id]),
        ])
        sendCounted(stanza)
        requestAcknowledgement()
        return id
    }

    /// XEP-0402: Fetch saved MUC bookmarks from the account's PEP node.
    public func fetchBookmarks() async throws -> [RoomBookmark] {
        let items = Stanza("items", ["node": MUCNS.bookmarks])
        let reply = try await sendIQ(type: "get", child: Stanza("pubsub", ["xmlns": MUCNS.pubsub], children: [items]))
        return Self.parseBookmarks(reply)
    }

    /// XEP-0402: Save or update a MUC bookmark in PEP.
    public func saveBookmark(_ bookmark: RoomBookmark) async throws {
        let pubsub = Self.buildSaveBookmarkPubSub(bookmark)
        _ = try await sendIQ(type: "set", child: pubsub)
    }

    /// XEP-0402: Retract a MUC bookmark from PEP.
    public func removeBookmark(roomJID: String) async throws {
        let retract = Stanza("retract", ["node": MUCNS.bookmarks, "notify": "true"], children: [
            Stanza("item", ["id": roomJID]),
        ])
        _ = try await sendIQ(type: "set", child: Stanza("pubsub", ["xmlns": MUCNS.pubsub], children: [retract]))
    }

    static func buildJoinRoomPresence(
        roomJID: String,
        nickname: String,
        password: String? = nil,
        maxHistoryStanzas: Int? = 50
    ) -> Stanza {
        let bare = roomJID.split(separator: "/", maxSplits: 1).first.map(String.init) ?? roomJID
        var xChildren: [Stanza] = []
        if let password, !password.isEmpty {
            xChildren.append(Stanza("password", text: password))
        }
        if let maxHistoryStanzas {
            xChildren.append(Stanza("history", ["maxstanzas": String(max(0, maxHistoryStanzas))]))
        }
        return Stanza("presence", ["to": "\(bare)/\(nickname)"], children: [
            Stanza("x", ["xmlns": MUCNS.muc], children: xChildren),
        ])
    }

    static func buildSaveBookmarkPubSub(_ bookmark: RoomBookmark) -> Stanza {
        var confAttrs: [String: String] = [
            "xmlns": MUCNS.bookmarks,
            "autojoin": bookmark.autoJoin ? "true" : "false",
        ]
        if let name = bookmark.name, !name.isEmpty { confAttrs["name"] = name }
        var confChildren: [Stanza] = []
        if let nick = bookmark.nick, !nick.isEmpty { confChildren.append(Stanza("nick", text: nick)) }
        if let password = bookmark.password, !password.isEmpty { confChildren.append(Stanza("password", text: password)) }
        let conference = Stanza("conference", confAttrs, children: confChildren)
        let publish = Stanza("publish", ["node": MUCNS.bookmarks], children: [
            Stanza("item", ["id": bookmark.jid], children: [conference]),
        ])
        return Stanza("pubsub", ["xmlns": MUCNS.pubsub], children: [publish])
    }

    static func parseBookmarks(_ iq: Stanza) -> [RoomBookmark] {
        guard let pubsub = iq.child("pubsub", xmlns: MUCNS.pubsub),
              let items = pubsub.child("items") else { return [] }
        return items.childrenNamed("item").compactMap { item in
            guard let jid = item["id"], !jid.isEmpty,
                  let conf = item.child("conference", xmlns: MUCNS.bookmarks) else { return nil }
            let autoJoin = conf["autojoin"] == "true" || conf["autojoin"] == "1"
            let name = conf["name"]?.trimmingCharacters(in: .whitespacesAndNewlines)
            let nick = conf.childText("nick")?.trimmingCharacters(in: .whitespacesAndNewlines)
            let password = conf.childText("password")
            return RoomBookmark(
                jid: jid,
                name: name?.isEmpty == false ? name : nil,
                nick: nick?.isEmpty == false ? nick : nil,
                autoJoin: autoJoin,
                password: password?.isEmpty == false ? password : nil
            )
        }
    }
}
