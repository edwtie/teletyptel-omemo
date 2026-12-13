# TeleTypTel OMEMO

**English** · [Nederlands](README.nl.md)

This repository contains the standalone end-to-end encryption library for TeleTypTel, an accessible XMPP messenger with real-time text (RTT) and Total Conversation for deaf users. It includes the XMPP helpers and test fixtures used to build and validate the library.

The implementation targets [XEP-0384 0.9.1 (OMEMO 2)](https://xmpp.org/extensions/attic/xep-0384-0.9.1.html) and [XEP-0420 0.5.0 (Stanza Content Encryption)](https://xmpp.org/extensions/attic/xep-0420-0.5.0.html), both experimental versions.

## Repository contents

| Path | Purpose |
| --- | --- |
| [C#](csharp/src/Xmpp/) | .NET 10 implementation with Bouncy Castle. Includes X3DH, Double Ratchet, protobuf encoding, device trust, and local key storage. |
| [PHP](php/lib/Xmpp/) | OMEMO helpers with libsodium, plus [protocol and cryptographic tests](php/tests/). |
| [Test tools](tools/) | [Independent Python payload reference](tools/omemo-payload-interop.py), [Twomemo cross-check](tools/omemo-twomemo-oracle.py), and the [session and live XMPP test harness](tools/omemo-session-interop.py). |
| [Documentation](docs/) | Design, protobuf schema, test vectors, and evidence for the audit candidate. |

OMEMO 2 uses AES-256-CBC with HMAC-SHA-256 (encrypt-then-MAC), HKDF-SHA-256, X3DH, and Double Ratchet. The documented checks include byte-level comparisons against Twomemo.

## Build and test

Run from the repository root with the .NET 10 SDK and PHP with libsodium.

~~~sh
dotnet build csharp/src/Teletyptel.Omemo.csproj -c Release
dotnet run --project csharp/tests/Teletyptel.Omemo.Tests.csproj -c Release
php php/tests/omemo-protobuf-smoke.php
php php/tests/omemo-audit-readiness.php
~~~

For reproducible session and live interop tests, see the [audit candidate](docs/OMEMO2_AUDIT_CANDIDATE.md) and the [CI workflow](.github/workflows/omemo2-tests.yml) for the Python 3.13 environment and disposable Prosody setup.

## Audit candidate and release status

The December 6, 2026 audit candidate fixes four protocol findings. The [recorded results](docs/audit-results/2026-12-06/README.md) include 24 passing C# test groups, 17 PHP regression checks, 24 independent C# ↔ Twomemo session checks, and 15 live XMPP checks. The live test covers one-to-one messaging and encrypted RTT in both directions. PHP validation covers local tests and test vectors.

Independent security review is pending. The candidate backend remains blocked for production. Integration into the TeleTypTel Messenger, durable transactional session storage, and migration of experimental device identities are separate work. See the [audit candidate](docs/OMEMO2_AUDIT_CANDIDATE.md) for scope, migration details, and release conditions.

## License

[MIT](LICENSE).
