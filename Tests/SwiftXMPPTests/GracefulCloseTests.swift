// Copyright (C) 2026 Simcast Inc.
// SPDX-License-Identifier: AGPL-3.0-or-later

import XCTest
import Network
@testable import SwiftXMPP

final class GracefulCloseTests: XCTestCase {
    func testFinalFrameIsWrittenBeforeSocketCloses() async throws {
        let queue = DispatchQueue(label: "xmpp.test.graceful-close")
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        let ready = expectation(description: "Local listener ready")
        let closed = expectation(description: "Final frame received and socket closed")
        let lock = NSLock()
        var received = Data()
        listener.stateUpdateHandler = { state in if case .ready = state { ready.fulfill() } }
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            func read() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, complete, error in
                    if let data { lock.withLock { received.append(data) } }
                    if complete || error != nil { connection.cancel(); closed.fulfill() }
                    else { read() }
                }
            }
            read()
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        await fulfillment(of: [ready], timeout: 3)
        let port = try XCTUnwrap(listener.port)
        let transport = StreamTransport()
        defer { transport.close() }
        try await transport.connect(host: "127.0.0.1", port: Int(port.rawValue), directTLS: false)
        let final = "<presence type='unavailable'/></stream:stream>"
        transport.finish(final)
        transport.send("must-not-follow-the-final-frame")
        await fulfillment(of: [closed], timeout: 3)
        XCTAssertEqual(lock.withLock { String(decoding: received, as: UTF8.self) }, final)
    }
}
