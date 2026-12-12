// Login Links example app. Copyright (C) 2026 Simcast Inc. AGPL-3.0.
//
// Sign in by scanning a code from a device that is already signed in, then
// show such a code yourself. The flow of urn:xmpp:login-link:0:
//
//   read a link -> confirm the account -> sign in once with its token and get
//   this device's FAST token -> later launches sign in with that token ->
//   "Sign out" invalidates it on the server and deletes it here.

import SwiftUI

@main
struct LoginLinkDemoApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(model)
        }
    }
}
