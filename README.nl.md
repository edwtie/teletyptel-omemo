# TeleTypTel OMEMO

[English](README.md) · **Nederlands**

Deze repository bevat de zelfstandige bibliotheek voor end-to-endversleuteling in TeleTypTel, een toegankelijke XMPP-messenger met realtime tekst (RTT) en Total Conversation voor dove gebruikers. De XMPP-hulpmiddelen en testopstellingen voor het bouwen en toetsen van de bibliotheek staan hier ook.

De implementatie volgt [XEP-0384 0.9.1 (OMEMO 2)](https://xmpp.org/extensions/attic/xep-0384-0.9.1.html) en [XEP-0420 0.5.0 (Stanza Content Encryption)](https://xmpp.org/extensions/attic/xep-0420-0.5.0.html). Beide versies hebben de status Experimental.

## Inhoud van de repository

| Pad | Doel |
| --- | --- |
| [C#](csharp/src/Xmpp/) | .NET 10-implementatie met Bouncy Castle. Bevat X3DH, Double Ratchet, protobuf-codering, apparaatvertrouwen en lokale sleutelopslag. |
| [PHP](php/lib/Xmpp/) | OMEMO-hulpfuncties met libsodium en [tests voor het protocol en de cryptografie](php/tests/). |
| [Testgereedschap](tools/) | [Onafhankelijke Python-referentie voor de payload](tools/omemo-payload-interop.py), [kruiscontrole met Twomemo](tools/omemo-twomemo-oracle.py) en [sessietests en live XMPP-tests](tools/omemo-session-interop.py). |
| [Documentatie](docs/) | Ontwerp, protobuf-schema, testvectoren en bewijs voor de auditkandidaat. |

OMEMO 2 gebruikt AES-256-CBC met HMAC-SHA-256 (encrypt-then-MAC), HKDF-SHA-256, X3DH en Double Ratchet. De gedocumenteerde controles omvatten vergelijkingen op byteniveau met Twomemo.

## Bouwen en testen

Voer deze opdrachten uit in de hoofdmap van de repository met de .NET 10 SDK en PHP met libsodium.

~~~sh
dotnet build csharp/src/Teletyptel.Omemo.csproj -c Release
dotnet run --project csharp/tests/Teletyptel.Omemo.Tests.csproj -c Release
php php/tests/omemo-protobuf-smoke.php
php php/tests/omemo-audit-readiness.php
~~~

Voor reproduceerbare sessietests en live interoperabiliteitstests staan de Python 3.13-omgeving en tijdelijke Prosody-opstelling beschreven bij de [auditkandidaat](docs/OMEMO2_AUDIT_CANDIDATE.md) en in de [CI-workflow](.github/workflows/omemo2-tests.yml).

## Auditkandidaat en releasestatus

De auditkandidaat van 6 december 2026 verhelpt vier protocolbevindingen. De [vastgelegde resultaten](docs/audit-results/2026-12-06/README.md) omvatten 24 geslaagde C#-testgroepen, 17 PHP-regressiecontroles, 24 onafhankelijke sessiecontroles tussen C# en Twomemo, en 15 live XMPP-controles. In de live proef zijn berichten tussen twee deelnemers en versleutelde RTT in beide richtingen getest. PHP is getoetst met lokale tests en testvectoren.

De onafhankelijke beveiligingsreview moet nog plaatsvinden. De auditbackend blijft geblokkeerd voor productie. Integratie in de TeleTypTel-messenger, duurzame transactionele sessieopslag en migratie van experimentele apparaatidentiteiten vragen afzonderlijk werk. Zie de [auditkandidaat](docs/OMEMO2_AUDIT_CANDIDATE.md) voor de reikwijdte, migratiedetails en releasevoorwaarden.

## Licentie

[MIT](LICENSE).
