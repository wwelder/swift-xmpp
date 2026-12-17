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
        self.jid = JID(jid)?.bare ?? jid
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
    public let originID: String?

    public init(
        id: String,
        roomJID: String,
        senderNick: String,
        body: String,
        subject: String? = nil,
        timestamp: Date,
        isDelayed: Bool = false,
        stanzaID: String? = nil,
        originID: String? = nil
    ) {
        self.id = id
        self.roomJID = JID(roomJID)?.bare ?? roomJID
        self.senderNick = senderNick
        self.body = body
        self.subject = subject
        self.timestamp = timestamp
        self.isDelayed = isDelayed
        self.stanzaID = stanzaID
        self.originID = originID
    }

    init?(from stanza: Stanza) {
        guard stanza.type == "groupchat" else { return nil }
        let rawFrom = stanza.from ?? ""
        guard !rawFrom.isEmpty else { return nil }
        let rawRoom: String
        let nick: String
        if let slash = rawFrom.firstIndex(of: "/") {
            rawRoom = String(rawFrom[..<slash])
            nick = String(rawFrom[rawFrom.index(after: slash)...])
        } else {
            rawRoom = rawFrom
            nick = ""
        }
        guard let room = JID(rawRoom)?.bare else { return nil }

        let bodyText = stanza.childText("body") ?? ""
        // XEP-0045 §7.2.16: a room subject change contains <subject/> and NO <body/> element.
        // Messages carrying both <body> (even empty <body/>) and <subject> are not topic updates.
        let subjectText = stanza.child("body") == nil ? stanza.childText("subject") : nil
        guard !bodyText.isEmpty || subjectText != nil else { return nil }

        let archiveID = stanza.childrenNamed("stanza-id", xmlns: "urn:xmpp:sid:0")
            .first(where: {
                guard let by = $0["by"], JID(by)?.bare == room, let id = $0["id"] else { return false }
                return !id.isEmpty
            })?["id"]
        let rawWireID = stanza.id
        let cleanWireID = (rawWireID?.isEmpty == false) ? rawWireID : nil
        let rawOriginID = stanza.child("origin-id", xmlns: "urn:xmpp:sid:0")?["id"]
        let cleanOriginID = (rawOriginID?.isEmpty == false) ? rawOriginID : nil

        self.roomJID = room
        self.senderNick = nick
        self.body = bodyText
        self.subject = subjectText
        self.stanzaID = archiveID
        self.originID = cleanOriginID
        // Prefer room-assigned stanza-id over sender-controlled id to prevent occupant ID collisions.
        self.id = archiveID ?? cleanWireID ?? cleanOriginID ?? UUID().uuidString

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
        self.roomJID = JID(roomJID)?.bare ?? roomJID
        self.nick = nick
        self.availability = availability
        self.affiliation = affiliation
        self.role = role
        self.isSelf = isSelf
    }

    init?(from stanza: Stanza) {
        guard stanza.type != "error", stanza.type != "probe",
              let mucUser = stanza.child("x", xmlns: "http://jabber.org/protocol/muc#user") else { return nil }
        let rawFrom = stanza.from ?? ""
        guard let slash = rawFrom.firstIndex(of: "/") else { return nil }
        let rawRoom = String(rawFrom[..<slash])
        let nick = String(rawFrom[rawFrom.index(after: slash)...])
        guard let room = JID(rawRoom)?.bare, !nick.isEmpty else { return nil }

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

/// XEP-0045 Multi-User Chat presence error (e.g. nickname conflict 409, password required 401, banned 403).
public struct RoomError: Equatable, Sendable {
    public let roomJID: String
    public let nick: String?
    public let condition: String
    public let text: String?

    public init(roomJID: String, nick: String?, condition: String, text: String? = nil) {
        self.roomJID = JID(roomJID)?.bare ?? roomJID
        self.nick = nick
        self.condition = condition
        self.text = text
    }

    init?(from stanza: Stanza) {
        guard stanza.type == "error", let err = stanza.child("error") else { return nil }
        let rawFrom = stanza.from ?? ""
        guard !rawFrom.isEmpty else { return nil }
        let rawRoom: String
        let parsedNick: String?
        if let slash = rawFrom.firstIndex(of: "/") {
            rawRoom = String(rawFrom[..<slash])
            let n = String(rawFrom[rawFrom.index(after: slash)...])
            parsedNick = n.isEmpty ? nil : n
        } else {
            rawRoom = rawFrom
            parsedNick = nil
        }
        guard let room = JID(rawRoom)?.bare else { return nil }
        let cond = err.children.first(where: { $0.name != "text" })?.name ?? err["type"] ?? "unknown"
        let errText = err.childText("text")?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.roomJID = room
        self.nick = parsedNick
        self.condition = cond
        self.text = errText?.isEmpty == false ? errText : nil
    }
}

extension XMPPSession {
    enum MUCNS {
        static let muc = "http://jabber.org/protocol/muc"
        static let mucUser = "http://jabber.org/protocol/muc#user"
        static let bookmarks = "urn:xmpp:bookmarks:1"
        static let pubsub = "http://jabber.org/protocol/pubsub"
        static let publishOptions = "http://jabber.org/protocol/pubsub#publish-options"
    }

    static func canonicalBareRoomJID(_ raw: String) -> String? {
        let bare = raw.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        return JID(bare)?.bare
    }

    /// XEP-0045 §7.2: Join a Multi-User Chat room with the requested nickname.
    public func joinRoom(_ roomJID: String, nickname: String, password: String? = nil, maxHistoryStanzas: Int? = 50) {
        guard let stanza = Self.buildJoinRoomPresence(roomJID: roomJID, nickname: nickname, password: password, maxHistoryStanzas: maxHistoryStanzas),
              let bare = Self.canonicalBareRoomJID(roomJID) else { return }
        joinedRooms.insert(bare)
        sendCounted(stanza)
        requestAcknowledgement()
    }

    /// XEP-0045 §7.14: Leave a Multi-User Chat room.
    public func leaveRoom(_ roomJID: String, nickname: String) {
        let cleanNick = nickname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let bare = Self.canonicalBareRoomJID(roomJID), !cleanNick.isEmpty else { return }
        joinedRooms.remove(bare)
        sendCounted(Stanza("presence", ["to": "\(bare)/\(cleanNick)", "type": "unavailable"]))
        requestAcknowledgement()
    }

    /// XEP-0045 §7.4: Send a message to a Multi-User Chat room. Returns the generated stanza ID, or nil if invalid/empty.
    @discardableResult
    public func sendRoomMessage(_ body: String, to roomJID: String) -> String? {
        guard let bare = Self.canonicalBareRoomJID(roomJID),
              !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        let id = UUID().uuidString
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

    /// XEP-0402: Save or update a MUC bookmark in PEP with private `whitelist` access and multi-item persistence.
    public func saveBookmark(_ bookmark: RoomBookmark) async throws {
        guard let pubsub = Self.buildSaveBookmarkPubSub(bookmark) else {
            throw Failure.unexpected("invalid room JID")
        }
        _ = try await sendIQ(type: "set", child: pubsub)
    }

    /// XEP-0402: Retract a MUC bookmark from PEP.
    public func removeBookmark(roomJID: String) async throws {
        guard let bare = Self.canonicalBareRoomJID(roomJID) else {
            throw Failure.unexpected("invalid room JID")
        }
        let retract = Stanza("retract", ["node": MUCNS.bookmarks, "notify": "true"], children: [
            Stanza("item", ["id": bare]),
        ])
        _ = try await sendIQ(type: "set", child: Stanza("pubsub", ["xmlns": MUCNS.pubsub], children: [retract]))
    }

    static func buildJoinRoomPresence(
        roomJID: String,
        nickname: String,
        password: String? = nil,
        maxHistoryStanzas: Int? = 50
    ) -> Stanza? {
        let cleanNick = nickname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let bare = canonicalBareRoomJID(roomJID), !cleanNick.isEmpty else { return nil }
        var xChildren: [Stanza] = []
        if let password, !password.isEmpty {
            xChildren.append(Stanza("password", text: password))
        }
        if let maxHistoryStanzas {
            xChildren.append(Stanza("history", ["maxstanzas": String(max(0, maxHistoryStanzas))]))
        }
        return Stanza("presence", ["to": "\(bare)/\(cleanNick)"], children: [
            Stanza("x", ["xmlns": MUCNS.muc], children: xChildren),
        ])
    }

    /// XEP-0402 §4.1 & §7: Publish bookmark with mandatory `<publish-options>` enforcing
    /// `pubsub#access_model = whitelist` (never exposing private rooms/passwords to contacts),
    /// `pubsub#persist_items = true`, and `pubsub#max_items = max`.
    static func buildSaveBookmarkPubSub(_ bookmark: RoomBookmark) -> Stanza? {
        guard let bare = canonicalBareRoomJID(bookmark.jid) else { return nil }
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
            Stanza("item", ["id": bare], children: [conference]),
        ])
        let optionsForm = Stanza("x", ["xmlns": "jabber:x:data", "type": "submit"], children: [
            Stanza("field", ["var": "FORM_TYPE", "type": "hidden"], children: [Stanza("value", text: MUCNS.publishOptions)]),
            Stanza("field", ["var": "pubsub#persist_items"], children: [Stanza("value", text: "true")]),
            Stanza("field", ["var": "pubsub#max_items"], children: [Stanza("value", text: "max")]),
            Stanza("field", ["var": "pubsub#send_last_published_item"], children: [Stanza("value", text: "never")]),
            Stanza("field", ["var": "pubsub#access_model"], children: [Stanza("value", text: "whitelist")]),
        ])
        let publishOptions = Stanza("publish-options", children: [optionsForm])
        return Stanza("pubsub", ["xmlns": MUCNS.pubsub], children: [publish, publishOptions])
    }

    static func parseBookmarks(_ iq: Stanza) -> [RoomBookmark] {
        guard let pubsub = iq.child("pubsub", xmlns: MUCNS.pubsub),
              let items = pubsub.child("items"),
              items["node"] == MUCNS.bookmarks else { return [] }
        return items.childrenNamed("item").compactMap { item in
            guard let rawJID = item["id"], let bare = canonicalBareRoomJID(rawJID),
                  let conf = item.child("conference", xmlns: MUCNS.bookmarks) else { return nil }
            let autoJoin = conf["autojoin"] == "true" || conf["autojoin"] == "1"
            let name = conf["name"]?.trimmingCharacters(in: .whitespacesAndNewlines)
            let nick = conf.childText("nick")?.trimmingCharacters(in: .whitespacesAndNewlines)
            let password = conf.childText("password")
            return RoomBookmark(
                jid: bare,
                name: name?.isEmpty == false ? name : nil,
                nick: nick?.isEmpty == false ? nick : nil,
                autoJoin: autoJoin,
                password: password?.isEmpty == false ? password : nil
            )
        }
    }
}
