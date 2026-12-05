# SwiftXMPP

A small XMPP client core for Apple platforms, written from the specifications.

No dependencies. Roughly a thousand lines. It connects, secures the stream,
authenticates with SCRAM, binds a resource, and tells you what the server can
do — which is everything a client needs before it starts being a client.

```swift
let session = XMPPSession()
let capabilities = try await session.connect(
    jid: JID("you@example.org")!,
    password: password
)

// What the server said it supports, not what we assumed about it.
capabilities.saslMechanisms   // ["SCRAM-SHA-256", "SCRAM-SHA-1", …]
capabilities.features         // disco#info
capabilities.services         // disco#items
```

## What it does

| | |
|---|---|
| RFC 6120 | stream negotiation, STARTTLS, SASL, resource binding |
| RFC 5802 / 7677 | SCRAM-SHA-1 and SCRAM-SHA-256, with the official test vectors |
| XEP-0030 | service discovery |
| XEP-0198 | stream management, with resumption after a dropped connection |
| XEP-0280 | message carbons |
| XEP-0352 | client state indication |
| XEP-0357 | push registration (the client's half) |
| XEP-0388 | SASL2, for Login Links and FAST; other sign-ins use RFC 6120 SASL as before |
| XEP-0484 | FAST: a per-device sign-in token, kept by a store you supply, invalidated on sign-out |
| Login Links | sign in with a one-time token from an `xmpp:…?login;token=…` link, usually a QR code |

STARTTLS is why the transport uses CFStream rather than Network.framework:
`NWConnection` fixes its security parameters at creation and cannot upgrade a
live plaintext connection, and that upgrade is what nearly every server offers
on port 5222.

## What it does not do yet

Message archives (XEP-0313) are not implemented, and so neither is Bind 2
(XEP-0386): a server that binds that way drops the account's offline messages
and expects the client to fetch them from the archive. After SASL2 the
resource is bound the RFC 6120 way. OMEMO (XEP-0384) is in progress, and
deserves a word about how.

End-to-end encryption is not a thing to implement casually, and none of the
primitives here are ours: X25519, Ed25519, HKDF, HMAC and AES all come from
CryptoKit. What CryptoKit lacks is XEdDSA — signing with the same Curve25519
key used for agreement, which OMEMO requires — and the map between the curve's
Montgomery and Edwards forms that XEdDSA is built on. The map is about a
hundred lines of field arithmetic in `OMEMO/FieldElement.swift`. It only ever
touches other people's public keys, never a secret, and it is checked against
CryptoKit itself: the same scalar produces the same point in both forms, and
the conversion has to agree bit for bit on hundreds of random keys before the
tests pass. Our own private keys never leave CryptoKit.

The protocol above that — X3DH, the Double Ratchet, and OMEMO's framing — is
written from the published Signal specifications and the XEP. It is not done
until it has exchanged messages with an existing OMEMO client, and the tests
say so.

## Login Links

A device that is signed in asks its server for a one-time link and shows it
as a QR code. A new device scans it, asks its user to confirm the account,
and signs in once with the token. In the same SASL2 exchange it receives a
FAST token of its own, which it uses from then on and invalidates when the
user signs out. No password is typed or sent. The protocol is specified in
[xmpp-login-link](https://github.com/wwelder/xmpp-login-link), which also has
a reference module for ejabberd.

```swift
// The new device: parse, show link.jid to the user, then on their yes:
let link = try LoginLink(parsing: scannedText)
_ = try await session.connect(
    jid: link.jid, credential: link.credential,
    fastStore: keychainStore, userAgent: UserAgent(id: installationID, software: "MyApp")
)

// Next launch: no credential, the device's FAST token.
_ = try await session.connect(jid: jid, credential: nil, fastStore: keychainStore, userAgent: agent)

// A signed-in device shows a code, and hides it at `expires`.
let (uri, expires) = try await session.createLoginLink()

// Sign out: the server forgets the token, and so does the store.
try await session.signOut()

// Sign out with no open session (the last sign-in failed, say): by account.
try await XMPPSession.invalidateFASTToken(for: jid, store: keychainStore, userAgent: agent)

// Or with a token already taken out of the store, so the device forgets it
// at once and the server part can finish in the background.
try await XMPPSession.invalidateFASTToken(token, for: jid, userAgent: agent)
```

A login token needs a `FASTTokenStore` and a `UserAgent`, and is sent only
over SASL2, to a server that offers FAST with `HT-SHA-256-NONE`. Otherwise
`connect` fails before the token leaves the device, and the link is not
spent. Tokens are kept under `JID.bare`, which is lowercased and has no
final dot, so `Alice@Example.org.` and `alice@example.org` are one account.
A caller that passes neither a login token nor a FAST store signs in as it
always did, with RFC 6120 SASL.

A link is never a reason to connect somewhere: only the account is read from
it. The server is the account's domain (or a `connectHost` your app was
configured with), and its certificate is checked against that domain.
`trustedCertificates` adds anchors for a private CA without turning that
check off.

`Examples/LoginLinkDemo.swiftpm` is an iOS app showing the whole flow: scan or
paste, confirm, sign in, show a code, sign out. `xmpp-cli` runs the same flow
from a terminal (`login-link`, `fast`, `create-link`, `sign-out`; see
`Sources/XMPPCLI/LoginLinkCommands.swift`). Against the test server in
xmpp-login-link (`test/server.sh start` there), with `LL` its checkout:

```sh
export XMPP_CONNECT_HOST=127.0.0.1 XMPP_CONNECT_PORT=15222 \
       XMPP_CA="$LL/test/certs/ca.pem" XMPP_STATE="$PWD/cli-state.json"
swift run xmpp-cli login-link "$("$LL/test/e2e.py" link alice@login-link.test)"  # stops to confirm; add --yes
swift run xmpp-cli fast alice@login-link.test
swift run xmpp-cli create-link alice@login-link.test  # "$LL/test/e2e.py" use '<link>' consumes it
swift run xmpp-cli sign-out alice@login-link.test
```

## Two decisions worth knowing about

**The server is authenticated too.** SCRAM is mutual: after the exchange the
client verifies the server's signature, and a peer that cannot produce it is
rejected. Skipping that check is the classic SCRAM implementation bug, because
everything still appears to work — logins succeed against real servers, and the
mutual half is silently gone.

**Certificates are validated.** A client that talks to servers run by strangers
has to verify them; accepting any certificate exposes the SASL exchange to
anyone on the path. The name checked is the JID's domain, wherever the
connection actually goes. Extra CA anchors and pinning are supported for the
self-hosted case, where a private CA is normal; both are explicit rather than
a blanket opt-out.

## Provenance

Written from RFC 6120, RFC 6121, RFC 5802, RFC 7677 and the XEP documents. Not
derived from any existing implementation. The protocol is a public
specification and always was; this exists because the good XMPP libraries for
Apple platforms are copyleft, their App Store builds are shipped by their own
copyright holders, and a third party cannot follow them there.

## Licence

AGPL-3.0. See `LICENSE`.

If you want it under other terms, ask — but understand the mechanism first: the
project can only offer you a different licence while its copyright stays in one
place. Contributions are accepted under a CLA for exactly that reason. A
codebase that accumulates contributions without one can never be relicensed
again, including by the people who started it.
