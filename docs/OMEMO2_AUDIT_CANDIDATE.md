# OMEMO 2 audit candidate — 2026-12-06

This candidate fixes four protocol defects found in standalone library revision
`92ae95f9ca84b6fb4c749049ce93b710f63eabdc`. It is ready to submit for external
review of this scope; it is not an audit certificate or a production release.

## Corrections

| Finding | Implemented behavior | Evidence |
| --- | --- | --- |
| JSON around per-device key material | Direct OMEMO AuthenticatedMessage protobuf; KeyExchange protobuf when `kex=true`, with mandatory metadata | C#/PHP negative tests, complete independent sessions |
| JIDs appended to X3DH associated data | Exactly the 64 wire bytes `IK_A || IK_B` | Exact-byte assertion and independent handshakes in both directions |
| Signature verification optional/unavailable, raw X25519 identities | Ed25519 wire identities and signed prekeys; verification mandatory; identity conversion for X25519 DH | Bouncy Castle/libsodium, signature tampering tests, independent sessions |
| Missing one-time prekeys accepted | Mandatory OPK selected at initiation; missing/unknown/consumed prekeys rejected | Negative tests, verified consumption after authenticated initial message |

Bundle XML now uses OMEMO 2 `spk`, `spks`, `ik`, and `pk`. PEP publishing uses
open access and the bundle node requests `max_items=max`. Malformed protobuf,
duplicate critical fields, oversized encodings, invalid device IDs and XML
structures are rejected. The session adapter retains initial key-exchange
metadata until an authenticated response and handles skipped keys and replay.

`XmppOmemoMessageProtector` encrypts SCE content, validates sender/recipient
affixes and returns only authenticated content. Outer plaintext cannot replace
decrypted content. The direct-chat fixture also carries bodyless XEP-0301 RTT,
including whitespace, wait events and Unicode.

## Design and migration

The implementation uses BouncyCastle.Cryptography 2.6.2 in C# and libsodium in
PHP for established signing and DH primitives. Public Ed25519-to-Montgomery
conversion follows RFC 7748; no custom cipher is introduced. OMEMO protocol
parameters are enforced at the agreement boundary.
XEP-0384 0.9.1 and XEP-0420 0.5.0 both have Experimental status; this candidate
targets those explicit versions rather than claiming a finalized protocol.

This preproduction change deliberately rejects old/unmarked identities. C#
identity records now carry `Algorithm = "Ed25519"` and a 32-byte Ed25519 seed;
PHP uses libsodium's 64-byte Ed25519 secret format. Both publish the same
32-byte Ed25519 public-key format. Do not relabel an old X25519 private scalar
as an Ed25519 seed. Existing experimental identities and sessions require an
explicit migration or new device identity, new bundle publication and renewed
peer verification. Do not silently overwrite deployed keys or trust records.
The local-device factory now signs its own signed prekey instead of accepting
a supplied signature. `kex=true` requires an actual KeyExchange header. The
associated-data helper accepts exactly two 32-byte identities, with no text suffix.

PHP helpers are not a recommendation to place end users' private keys on a
server. Session interoperability below exercises the C# implementation; PHP
has lint, vectors and targeted crypto/protocol tests, not a live client test.

## Reproducible validation

Requirements: .NET 10 SDK, Python 3.13, Docker, and Python dependencies pinned
in `tools/interop-requirements.lock.txt`. Tests use disposable fictional accounts
and no production credentials. Commands below run from the repository root.

```sh
dotnet run --project csharp/tests/Teletyptel.Omemo.Tests.csproj -c Release
dotnet build tools/dotnet-interop/InteropDriver.csproj -c Release
python -m venv .venv
# Activate .venv using the command appropriate to your shell.
python -m pip install -r tools/interop-requirements.lock.txt
python tools/omemo-session-interop.py
```

For live testing, start the pinned Prosody image with the supplied disposable
configuration, register the two fictional accounts and run:

```sh
python tools/omemo-session-interop.py --live
```

The exact Docker setup, PHP checks and cleanup commands are in
`.github/workflows/omemo2-tests.yml`. Port 55323 is bound only to 127.0.0.1;
this disposable fixture disables TLS and permits plaintext authentication only
within the loopback test setup. It must not be used as a production config.

Observed results on 2026-12-06 ([captured local test logs](audit-results/2026-12-06/README.md)):

| Check | Result |
| --- | --- |
| C# Release build | 0 warnings, 0 errors |
| C# test harness | 24 named test groups passed |
| PHP 8.4.28 syntax and original protobuf smoke | Passed |
| PHP audit regression checks | 17 passed |
| Complete C# ↔ Twomemo session/wire/SCE checks | 24 passed |
| Live XMPP/PEP/SCE/bodyless RTT checks | 15 passed |

The independent peer is a headless client built with Slixmpp 1.18.0 and
**unmodified Twomemo 2.1.0** for its cryptography, session and ratchet logic,
plus a thin XML/SCE fixture adapter in this repository. Both sides use Slixmpp
as the XMPP transport; the cryptographic implementations are independent.
This is not evidence of testing a stock graphical client or the deployed
TeleTypTel UI. Both initiation directions, repeated initial key exchanges,
acknowledgment, out-of-order traffic, replay rejection and backend reload over
the same in-memory store are covered. Reload is not a durable process restart.

## External review and release boundaries

`XmppOmemoAuditSessionBackend.IsProductionReady` deliberately remains false;
the production guard rejects it. Correct signatures are not labeled as an
external audit. Do not enable release merely by changing that flag.

The fixture uses in-memory session/device/trust stores. A production integration
must provide durable encrypted state and atomic crash-safe updates covering
ratchet state and OPK consumption. Current session save and device-key
consumption are separate operations. Review concurrent sessions, competing
initiations, signed-prekey rotation, device changes, recovery, resource limits,
multi-device/carbon/MAM behavior and trust UX in that integration. The live test
is a two-device, one-to-one scenario, not the complete deployment matrix.

This standalone candidate does not update the private Messenger repository or
the running TeleTypTel service. Application integration and its persistence,
transport, accessibility and lifecycle tests remain a separate release scope.

## Primary references

- [XEP-0384 0.9.1](https://xmpp.org/extensions/attic/xep-0384-0.9.1.html): identity/signature profile, mandatory OPKs, X3DH AD, protobuf and PEP.
- [XEP-0420 0.5.0](https://xmpp.org/extensions/attic/xep-0420-0.5.0.html): SCE content and affixes.
- [RFC 7748 section 4.1](https://www.rfc-editor.org/rfc/rfc7748#section-4.1): public Edwards/Montgomery mapping.
- [Bouncy Castle Ed25519 implementation](https://github.com/bcgit/bc-csharp/blob/release-2.6.2/crypto/src/math/ec/rfc8032/Ed25519.cs).
- [libsodium Ed25519/X25519 conversion](https://doc.libsodium.org/advanced/ed25519-curve25519).
- [Twomemo source](https://github.com/Syndace/python-twomemo) and [documentation](https://python-twomemo.readthedocs.io/).
