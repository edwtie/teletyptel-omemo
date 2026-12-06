# TeleTypTel — OMEMO

End-to-end encryptie (OMEMO, [XEP-0384](https://xmpp.org/extensions/xep-0384.html)
versie 0.9.1 / "OMEMO 2") voor **TeleTypTel**, een toegankelijke XMPP-messenger met
realtime-tekst (RTT) en Total Conversation voor dove gebruikers.

Deze repository bevat **alleen** de OMEMO-laag en de XMPP-hulpbestanden die nodig
zijn om die te bouwen en te testen — los van de rest van TeleTypTel (server,
gateway en noodhulp-routering horen daar niet bij).

> **English:** End-to-end encryption (OMEMO / XEP-0384 0.9.1) for TeleTypTel, an
> accessible XMPP messenger with real-time text for deaf users. This repo contains
> only the OMEMO layer plus the minimal XMPP helpers needed to build and test it.

## Wat zit erin

- **C#** (`csharp/src/Xmpp/`) — de OMEMO-kern: payload-crypto, Double Ratchet,
  X3DH, protobuf-wireformat, trust en lokale sleutelopslag. .NET 10, BouncyCastle.
- **PHP** (`php/lib/Xmpp/`) — dezelfde OMEMO-laag in PHP (serverzijde/helpers).
- **Tests & gereedschap**:
  - `php/tests/omemo-protobuf-smoke.php` — protobuf- en message-AEAD-vectoren
  - `tools/omemo-payload-interop.py` — onafhankelijke Python-referentie (payload)
  - `tools/omemo-twomemo-oracle.py` — kruiscontrole tegen de canonieke
    [twomemo](https://github.com/Syndace/python-twomemo)-stack
- **Documentatie** (`docs/`) — ontwerp, protobuf-schema en bekende testvectoren.

## Crypto in het kort

OMEMO 2: AES-256-CBC + HMAC-SHA-256 (encrypt-then-MAC), HKDF-SHA-256, Double
Ratchet + X3DH. De wire-format en KDF-labels zijn byte-voor-byte gecontroleerd
tegen de canonieke twomemo-referentie.

## Bouwen en testen

```sh
# C# — bouwen en de OMEMO-tests draaien (24 testgroepen)
dotnet build csharp/src/Teletyptel.Omemo.csproj
dotnet run --project csharp/tests/Teletyptel.Omemo.Tests.csproj

# PHP smoke-test
php php/tests/omemo-protobuf-smoke.php

# Python-oracle (optioneel; vereist de twomemo-stack)
python tools/omemo-twomemo-oracle.py
```

## Status

De vier gevonden protocolproblemen zijn hersteld in de auditkandidaat van
6 december 2026. Volledige sessies en live XMPP-uitwisseling zijn getest tegen
een onafhankelijke Twomemo-stack, inclusief versleutelde RTT in beide richtingen.
Zie [auditkandidaat en reproduceerbare tests](docs/OMEMO2_AUDIT_CANDIDATE.md)
voor de precieze testdekking, migratie en resterende voorwaarden.

De code is **nog niet onafhankelijk geaudit**. De auditbackend blijft expliciet
geblokkeerd voor productie. Duurzame transactionele sessieopslag en de integratie
in de uiteindelijke Messenger vallen buiten deze zelfstandige libraryproef.
De oudere ontwerpdocumenten beschrijven historische stappen; het bovenstaande
auditdocument beschrijft deze kandidaat.

## Licentie

[MIT](LICENSE).
