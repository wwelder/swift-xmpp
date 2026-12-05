// Login Links example app. Copyright (C) 2026 Baseco. AGPL-3.0.

import CoreImage.CIFilterBuiltins
import SwiftUI
import SwiftXMPP
import UniformTypeIdentifiers

struct ContentView: View {
    @Environment(AppModel.self) private var model
    @State private var showSettings = false

    var body: some View {
        NavigationStack {
            Group {
                switch model.phase {
                case .signedOut:
                    SignedOutView()
                case let .confirming(link):
                    ConfirmView(link: link)
                case .signingIn:
                    ProgressView("Signing in…")
                case let .signedIn(jid):
                    SignedInView(jid: jid)
                case let .failed(message):
                    ContentUnavailableView {
                        Label("Could not sign in", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text(message)
                    } actions: {
                        Button("OK") { model.cancelConfirmation() }
                        if let account = model.storedAccount {
                            Button("Sign out of \(account)", role: .destructive) {
                                Task { await model.signOut() }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Login Links")
            .toolbar {
                Button { showSettings = true } label: { Image(systemName: "gearshape") }
                    .accessibilityLabel("Settings")
            }
            .sheet(isPresented: $showSettings) { SettingsView() }
        }
        .task { await model.restore() }
    }
}

/// Read a link: camera or clipboard. Either way it only leads to the
/// confirmation screen.
struct SignedOutView: View {
    @Environment(AppModel.self) private var model
    @State private var scanning = false

    var body: some View {
        VStack(spacing: 24) {
            Text("On a device where you are signed in, show a sign-in code. Then scan it here, or copy the link and paste it.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Button {
                scanning = true
            } label: {
                Label("Scan a sign-in code", systemImage: "qrcode.viewfinder")
            }
            .buttonStyle(.borderedProminent)
            PasteButton(payloadType: String.self) { strings in
                Task { @MainActor in model.received(strings.first ?? "") }
            }
            if let error = model.linkError {
                Text(error).foregroundStyle(.red)
            }
            // A token kept from a sign-in that failed: say so, and let the
            // user end it instead of waiting for the next launch to use it.
            if let account = model.storedAccount {
                VStack(spacing: 12) {
                    Text("This device is still signed in as \(account), but not connected.")
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.secondary)
                    HStack {
                        Button("Connect") { Task { await model.restore() } }
                        Button("Sign out", role: .destructive) { Task { await model.signOut() } }
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
        .padding()
        .sheet(isPresented: $scanning) {
            QRScannerView { code in
                scanning = false
                model.received(code)
            }
            .ignoresSafeArea()
        }
    }
}

/// The confirmation the specification requires before any link is used:
/// whose account, which server, what it replaces, and a warning.
struct ConfirmView: View {
    @Environment(AppModel.self) private var model
    let link: LoginLink

    var body: some View {
        Form {
            Section("Sign in as") {
                Text(link.jid.bare)
                    .font(.title2.weight(.semibold))
                    .textSelection(.enabled)
                LabeledContent("Server", value: link.jid.domain)
                if let current = model.storedAccount {
                    LabeledContent("Replaces", value: current)
                }
            }
            Section {
                Label("Continue only if you made this code yourself, on a device you control. "
                      + "A code from someone else signs this device in to their account.",
                      systemImage: "exclamationmark.shield")
                if link.token == nil {
                    Label("This code contains the account's password.", systemImage: "key.slash")
                        .foregroundStyle(.red)
                }
            }
            Section {
                Button("Sign in as \(link.jid.local)") {
                    Task { await model.confirm(link) }
                }
                .bold()
                Button("Cancel", role: .cancel) { model.cancelConfirmation() }
            }
        }
    }
}

struct SignedInView: View {
    @Environment(AppModel.self) private var model
    let jid: String

    var body: some View {
        List {
            Section("Signed in") {
                Text(jid).textSelection(.enabled)
            }
            Section {
                NavigationLink("Show a sign-in code") { LinkView() }
                Button("Sign out", role: .destructive) {
                    Task { await model.signOut() }
                }
            } footer: {
                Text("Signing out makes the server forget this device's sign-in token.")
            }
        }
    }
}

/// Shows a login link as a QR code with the account and a countdown, and replaces it shortly
/// before it expires for as long as the screen is open. Hidden while the
/// screen is recorded or mirrored.
struct LinkView: View {
    @Environment(AppModel.self) private var model
    @State private var link: String?
    @State private var expires: Date?
    /// When the shown code stops working: its expiry, or a minute after it
    /// was fetched when the server gave none. The code is not shown past it.
    @State private var deadline: Date?
    @State private var error: String?
    @State private var captured = UIScreen.main.isCaptured

    var body: some View {
        VStack(spacing: 20) {
            if captured {
                ContentUnavailableView("Hidden while the screen is shared",
                                       systemImage: "eye.slash",
                                       description: Text("Stop recording or mirroring to see the code."))
            } else if let link, let deadline, let image = qrImage(link) {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    if context.date < deadline {
                        VStack(spacing: 20) {
                            if let account = model.signedInAccount {
                                Text("Signs in as \(account)").font(.headline)
                            }
                            Image(uiImage: image)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(maxWidth: 320)
                                .accessibilityLabel("Sign-in code")
                            if expires != nil {
                                let left = max(0, Int(deadline.timeIntervalSince(context.date)))
                                Text("Valid for \(left / 60):\(String(format: "%02d", left % 60))")
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                            }
                            Button("Copy link") {
                                // The screen redraws once a second; a tap in
                                // the last moment must not copy a dead code.
                                guard Date() < deadline else { return }
                                // Local only, and gone from the clipboard when the token is.
                                UIPasteboard.general.setItems(
                                    [[UTType.plainText.identifier: link]],
                                    options: [.localOnly: true, .expirationDate: deadline]
                                )
                            }
                            Text("Scan this on the new device. It works once.")
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        // Expired and not yet replaced: nothing to scan.
                        ProgressView("Getting a new code…")
                    }
                }
            } else if let error {
                Text(error).foregroundStyle(.red)
            } else {
                ProgressView()
            }
        }
        .padding()
        .navigationTitle("Sign-in code")
        .task { await keepFresh() }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = UIScreen.main.isCaptured
        }
        .onDisappear {
            link = nil
            deadline = nil
        }
    }

    /// Fetch a link, wait until shortly before it lapses, fetch another.
    private func keepFresh() async {
        while !Task.isCancelled {
            do {
                let fresh = try await model.createLink()
                let lapses = fresh.expires ?? .now.addingTimeInterval(60)
                link = fresh.link
                expires = fresh.expires
                deadline = lapses
                error = nil
                // The floor keeps a code with a very short or skewed expiry
                // from refetching in a loop; it is hidden at `deadline` anyway.
                try await Task.sleep(for: .seconds(max(5, lapses.timeIntervalSinceNow - 10)))
            } catch is CancellationError {
                return
            } catch {
                self.error = error.localizedDescription
                link = nil
                deadline = nil
                return
            }
        }
    }

    private func qrImage(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 10, y: 10)),
              let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: image)
    }
}

/// Where to reach a test server. Optional: without it the app connects to
/// the account's domain on port 5222 like any client. The certificate is
/// always checked against the account's domain.
struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @AppStorage(Settings.host) private var host = ""
    @AppStorage(Settings.port) private var port = ""
    @AppStorage(Settings.ca) private var ca = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Connect host", text: $host)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Port (5222)", text: $port)
                        .keyboardType(.numberPad)
                } header: {
                    Text("Test server")
                } footer: {
                    Text("Only for servers whose domain does not resolve, such as a local test server. Never taken from a code.")
                }
                Section {
                    TextEditor(text: $ca)
                        .font(.caption.monospaced())
                        .frame(minHeight: 120)
                } header: {
                    Text("Extra CA certificate (PEM)")
                } footer: {
                    Text("Trusted in addition to the system's. The server's certificate must still name the account's domain.")
                }
            }
            .navigationTitle("Settings")
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}
