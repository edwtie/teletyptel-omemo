# Local test evidence — 2026-12-06

These logs were captured on Windows for implementation commit
`165926beacb73496293fd92cbad9435b6dd72a9e`. This evidence-only commit does not
change the tested implementation. Local checkout paths are replaced with
`<checkout>`; the accounts shown are disposable fictional loopback fixtures.

| Evidence | Result |
| --- | --- |
| [C# tests](csharp-tests.txt) | 24 named test groups passed |
| [Release interop-driver build](interop-build.txt) | No warnings or errors |
| [Independent session and live XMPP tests](independent-live-tests.txt) | 24 full-session + 15 live checks passed |
| [PHP lint and tests](php-tests.txt) | Syntax checks, original smoke, 17 regression checks passed |
| [Environment](environment.txt) | Python, .NET SDK and Python package versions |

See the [audit report](../../OMEMO2_AUDIT_CANDIDATE.md) for reproduction,
protocol versions, pinned Docker images, migration and remaining release
conditions. The independent peer uses unmodified Twomemo cryptography with
Slixmpp and a thin fixture XML/SCE adapter. These logs do not establish stock
GUI-client interoperability, an external audit, or production readiness.
GitHub Actions results are separate from this locally captured evidence.
