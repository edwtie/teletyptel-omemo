> Historical document: this predates the 2026-12-06 fixes. For the current candidate, test coverage and remaining release conditions, see [OMEMO2_AUDIT_CANDIDATE.md](OMEMO2_AUDIT_CANDIDATE.md).

# OMEMO naar productie — stappenplan

**Doel:** OMEMO (XEP-0384) van *experimenteel* naar een eerlijke, publieke
end-to-end-versleuteling-claim brengen.

**Datum:** 5 december 2026

## Waar we nu staan

De volledige OMEMO-crypto is al gebouwd en getest op wire-/eenheidsniveau:

- C#-kern: `src/Tiedragon.XmppMessenger.Core/Xmpp/XmppOmemo*.cs`
  (X3DH, Double Ratchet, payload-crypto, trust/vingerafdrukken, sessie- en
  sleutelopslag, secret-vaults, signed-pre-key-verifier).
- Standalone PHP: `php/lib/Xmpp/XmppOmemo*.php`
  (sodium X25519 + openssl AES-256-GCM, zonder C#/.NET-afhankelijkheid).
- Namespace `urn:xmpp:omemo:2` (OMEMO 2, de huidige versie).
- Documenten: `OMEMO_BACKEND_DECISION.md`, `OMEMO_DOUBLE_RATCHET_AUDIT.md`,
  `OMEMO_INTEROP_SMOKE.md`.

**Status:** bewust *experimenteel / audit-gated*. `XmppOmemoProductionGuard`
weigert productie-modus tot alles hieronder klopt. De PHP-server mag **nooit** de
eigenaar worden van de langlevende privésleutels van gebruikers; sleutels blijven
op het randapparaat.

## Hoofdprincipe

Geen eigen crypto uitrollen zonder vangnet: **toetsen tegen een referentie**
(python-omemo), **live testen** tegen bestaande clients (Dino/Gajim) en
**onafhankelijk laten reviewen** vóór enige publieke claim.

## De versleutelingsgrens (ontwerp, blijft zo)

- **Privé-chat gebruiker ↔ gebruiker:** end-to-end met OMEMO.
- **Bij de gateway stopt E2E:** richting externe diensten (tolkbemiddeling,
  nooddiensten) en de SIP-wereld geldt transport-versleuteling (TLS / DTLS-SRTP),
  want die partijen moeten de inhoud lezen. Dit is geen zwakte maar een eerlijke
  grens — en iets wat veel bestaande teksttelefonie helemaal niet biedt.

---

## Openstaande punten en hoe we ze oplossen

### 1. XEdDSA signed-pre-key-verificatie
Nu alleen een "guard". Implementeer echte XEdDSA (Ed25519-handtekening over
Curve25519-sleutels) met Bouncy Castle (C#) / libsodium (PHP). De XEP-0384-spec
zegt expliciet dat zelfs libsignal XEdDSA moet "aanzetten" om OMEMO-compatibel te
zijn. **Belangrijkste ontbrekende crypto-stuk.**
- [ ] XEdDSA-verifier productie-compleet in `XmppOmemoSignedPreKeyVerifier.cs`
- [ ] Zelfde verificatie in de PHP-route

### 2. Payload-cipher gelijktrekken voor interop  ⚠️
OMEMO 2 versleutelt de berichtinhoud met **AES-256-CBC + HMAC-SHA-256** (via
XEP-0420). Onze audit noemt AES-256-GCM.

**Bevinding (5 dec 2026) — BEVESTIGD, grotere scope dan gedacht.** Uit XEP-0384
v0.9.1 §4.4: de inhoud wordt versleuteld met **AES-256-CBC + HMAC-SHA-256**;
HKDF-SHA-256 (salt = 32 nul-bytes, info `"OMEMO Payload"` resp.
`"OMEMO Message Key Material"`) levert **80 bytes** → 32-byte sleutel +
32-byte HMAC-sleutel + 16-byte IV; HMAC-SHA-256 over de ciphertext, **afgekapt
tot 16 bytes**; **encrypt-then-MAC**. De IV wordt afgeleid, niet verstuurd.
Onze code gebruikt **AES-256-GCM** (12-byte nonce, 16-byte GCM-tag) op **twee**
plekken:
- payload-laag: `XmppOmemoPayloadCrypto.cs` (AesGcm);
- ratchet-berichtlaag: `XmppOmemoDoubleRatchet.cs` (AesGcm; HKDF levert 44 bytes
  = sleutel+nonce i.p.v. 80).
Gevolg: bestaande OMEMO-clients kunnen onze berichten niet ontsleutelen.

**Te doen:**
- [x] C#: `XmppOmemoPayloadCrypto` naar AES-256-CBC + HMAC-SHA-256 (HKDF 80 →
  32/32/16, HMAC 16 bytes, encrypt-then-MAC). `PayloadSecret` = sleutel‖HMAC
  (48 bytes); IV afgeleid, niet opgeslagen. *(gedaan, 5 dec 2026)*
- [x] C#-tests bijgewerkt + tamper-check; hele testsuite groen. `XmppOmemoDoubleRatchet`
  is ontkoppeld van de oude payload-constanten (gedrag ongewijzigd).
- [x] C#: ratchet-berichtlaag in `XmppOmemoDoubleRatchet` naar AES-256-CBC +
  HMAC-SHA-256 (encrypt-then-MAC, HMAC over associated-data‖ciphertext, 16 bytes),
  HKDF-info `"OMEMO Message Key Material"`. Tests groen. *(gedaan, 5 dec 2026)*
  Let op: zie de wire-interop-gapanalyse hieronder voor wat er nog méér nodig is.

### Wire-interop (Double Ratchet + X3DH) — gapanalyse (5 dec 2026)

Uit XEP-0384 v0.9.1 (§4.2–4.5, §12 protobuf). **Al goed:** X3DH-math (DH1–DH4,
0xFF-prefix 32 bytes, nul-salt, 32-byte output, AD = Encode(IK_A)‖Encode(IK_B)),
chain-KDF (HMAC 0x01=message / 0x02=chain), bericht- en payload-cipher
(AES-256-CBC + HMAC).

- [x] KDF-labels op de spec: X3DH `"OMEMO X3DH"`, root `"OMEMO Root Chain"`
  (C# + PHP). *(gedaan; PHP geverifieerd, C#-build nog te verifiëren)*
- [x] **Protobuf-codec** (C#): `XmppOmemoProtobuf` — minimale proto2-encoder/decoder
  voor `OMEMOMessage{n=1,pn=2,dh_pub=3,ciphertext=4}`,
  `OMEMOAuthenticatedMessage{mac=1,message=2}` en
  `OMEMOKeyExchange{pk_id=1,spk_id=2,ik=3,ek=4,message=5}`, zonder externe
  afhankelijkheid. Byte-identiek aan twomemo's output (test: *"protobuf matches
  reference vectors"*). *(gedaan, 5 dec 2026)*
- [x] **Protobuf ingeplugd in de C#-ratchet**: de berichtlaag produceert nu een
  `OMEMOAuthenticatedMessage` (header in `OMEMOMessage`, MAC over
  AD ‖ geserialiseerde OMEMOMessage). Publieke AEAD-helpers
  `EncryptMessageKeyAead`/`DecryptMessageKeyAead`, byte-geverifieerd tegen een
  message-niveau twomemo-KAT (test *"ratchet message matches reference vector"*);
  volledige ratchet-round-trip groen. De oude `CreateAssociatedData`/`EncodeHeader`
  zijn hierdoor dood en kunnen worden opgeruimd. *(gedaan, 5 dec 2026)*
- [x] **PHP-spiegel** van de protobuf-berichtlaag: `XmppOmemoProtobuf.php` (zelfde
  minimale proto2-codec) + `encryptMessageKeyAead`/`decryptMessageKeyAead` in de
  PHP-ratchet. Byte-identiek aan twomemo (`php/tests/omemo-protobuf-smoke.php`:
  3 vectoren + berichtlaag-KAT + tamper-check); ratchet-round-trip groen.
  *(gedaan, 5 dec 2026)*
- [x] **`<encrypted>`-XML op OMEMO 2** (C# + PHP): `<header sid>`, `<keys jid>`,
  `<key rid kex>` (het oude `prekey`-attribuut vervangen door `kex`, bevestigd via
  twomemo's XML-schema), `<payload>`. `<key>` draagt base64(OMEMOAuthenticatedMessage).
  Tests + smoke groen. *(gedaan, 5 dec 2026)*
- [ ] **OMEMOKeyExchange-wrapping** voor het eerste bericht (`kex="true"`): het
  `<key>` moet dan een OMEMOKeyExchange dragen (pk_id, spk_id, ik, ek + de
  authenticated message). Hangt samen met Ed25519/XEdDSA (fase 2).
- [ ] **Ed25519/XEdDSA-identiteitssleutels** (fase 2, audit) — zie boven.
- [ ] **Ed25519/XEdDSA-identiteitssleutels** (grote stap): nu X25519
  (sodium_crypto_box). Spec: IK wordt als **Ed25519** uitgewisseld, voor DH
  geconverteerd naar Curve25519 (libsodium `crypto_sign_ed25519_*_to_curve25519`),
  handtekeningen via XEdDSA/Ed25519 (RFC 8032). Raakt bundle-formaat + punt 1.
- [x] **Oracle opgezet:** de canonieke Syndace-stack (`twomemo` 2.1, `OMEMO`,
  `DoubleRatchet`, `X3DH`, `XEdDSA`) als referentie. `tools/omemo-twomemo-oracle.py`
  bevestigt dat onze payload-crypto **byte-identiek** is aan twomemo (zelfde
  known-answer-vector als de C#-test). twomemo's broncode bevestigt bovendien dat
  onze **labels exact kloppen** (`OMEMO Payload`/`Message Key Material`/`Root
  Chain`/`X3DH`) en de 80-byte HKDF-split + AES-256-CBC. *(gedaan, 5 dec 2026)*
  Vereist `pip install twomemo`.
- [ ] **Session-niveau oracle** voor protobuf + ratchet + X3DH: gebruik
  `twomemo.twomemo_pb2` (OMEMOMessage/…) en `twomemo`'s `build_session_*` /
  `encrypt_key_material` om vectoren te genereren die de protobuf-/Ed25519-
  herschrijving sturen en verifiëren.

  **Protobuf-schema bevestigd (uit twomemo_pb2):**
  - `OMEMOMessage { n=1:uint32, pn=2:uint32, dh_pub=3:bytes, ciphertext=4:bytes }`
  - `OMEMOAuthenticatedMessage { mac=1:bytes, message=2:bytes }`
  - `OMEMOKeyExchange { pk_id=1:uint32, spk_id=2:uint32, ik=3:bytes, ek=4:bytes, message=5:OMEMOAuthenticatedMessage }`

  **Referentie-wire-vector** (ijkpunt voor onze protobuf-encoder):
  `OMEMOMessage{n=5, pn=3, dh_pub=00..1f, ciphertext="geheim bericht"}` →
  base64 `CAUQAxogAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8iDmdlaGVpbSBiZXJpY2h0`.
  De protobuf-laag (custom-binaire header vervangen) is hiermee **test-gedreven
  te bouwen** en is mechanisch/laag-risico (C#: Google.Protobuf; PHP: protobuf).
  De MAC gaat dan over AD ‖ geserialiseerde OMEMOMessage.
- [ ] **Strategiekeuze:** zelf de Signal-stack + protobuf + XEdDSA bouwen, óf
  binden aan een geauditeerde library (libsignal / libomemo-c / Syndace-stack).
  Audit-terrein (fase 2).
- [x] PHP-spiegel (`XmppOmemoDoubleRatchet.php`) gelijktrekken: berichtlaag naar
  AES-256-CBC + HMAC-SHA-256 (openssl + hash_hmac, hash_equals), HKDF-info
  `"OMEMO Message Key Material"`, `isAvailable()` eist nu aes-256-cbc. PHP-lint
  schoon, `php/tests/xmpp-library-smoke.php` groen. *(gedaan, 5 dec 2026)*
- [x] **Interop-ijkpunt (payload-laag):** onafhankelijke Python-referentie
  `tools/omemo-payload-interop.py`; C# levert byte-identieke output
  (known-answer-test in de suite: *"XMPP OMEMO payload matches Python interop
  vector"*). Vereist `pip install cryptography`. *(gedaan, 5 dec 2026)*
- [ ] Interop-vector ook voor de ratchet-berichtlaag (zodra die om is).

### 3. Externe test-vectoren
Toets de engine tegen de referentie-implementatie **python-omemo** (Syndace),
die OMEMO 2 ondersteunt. Bekende berichten heen-en-weer draaien en vergelijken.
- [ ] Interop-testharnas tegen python-omemo
- [ ] Signal Double-Ratchet / X3DH-testvectoren ingebouwd

### 4. Live interop (route staat al in `OMEMO_INTEROP_SMOKE.md`)
Op onze eigen ejabberd: 2 accounts, onze client + **Dino** of **Gajim** (beide
lezen al OMEMO 2). Pass-criteria aflopen (device-lijsten, bundles, vingerafdruk
vóór vertrouwen, herstel na herstart). Let op: OMEMO-interop struikelt vaak op de
**PEP/PubSub-config in ejabberd** — zet persistente items en open toegangsmodel
goed.
- [ ] Live smoke met Dino/Gajim geslaagd
- [ ] ejabberd PEP/PubSub-config vastgelegd

### 5. Backend-adapter + productie-waakhond
Koppel de in-tree ratchet achter `IXmppOmemoSessionBackend`, met versleutelde
sessie-opslag en one-time-prekey-verbruik/aanvulling. Dan accepteert
`XmppOmemoProductionGuard` het pas.
- [ ] Backend-adapter in-tree ratchet → OMEMO key-transports
- [ ] One-time-prekey-verbruik en -aanvulling (beleid)
- [ ] Persistente, at-rest versleutelde sessie-opslag

### 6. Herstel- en vertrouwen-UX
Apparaat verwijderen, vertrouwen resetten, back-up/herstel — begrijpelijk in
eenvoudige taal. Sleutels blijven op het randapparaat.
- [ ] Vingerafdruk-UI (blind trust before verification + handmatig)
- [ ] Apparaatbeheer en herstel/back-up voor gewone gebruikers

### 7. Browser-client (nu bewust uit)
Realistische route = het **Converse.js-model**: laad een Signal/OMEMO-lib los in
de pagina, bewaar sessie-state in IndexedDB, zet OMEMO uit op niet-vertrouwde
apparaten. Of compileer de ratchet naar **WASM** (de "reviewed WASM route").
Eerlijk: in de browser is het serveren van de JS zelf een vertrouwenspunt — dus
**native apps = sterkste E2E**, browser = "beschermt tegen meekijken op de
server".
- [ ] Beoordeelde WASM- of los-geladen-lib-route voor de browser
- [ ] OMEMO uit op niet-vertrouwde apparaten

### 8. Native Android/iOS
Native bridge (Swift/Kotlin) naar de ratchet-engine; sleutels in
Keychain/Keystore. **Status:** nog geen OMEMO-crypto in de Swift-code (iOS staat
als "Planned" in `OMEMO_BACKEND_DECISION.md`).
- [ ] Android-bridge
- [ ] iOS-bridge
- Let op iOS: **CryptoKit heeft géén AES-CBC** (wel HKDF-SHA256, HMAC, AES-GCM).
  Gebruik **CommonCrypto** (`kCCAlgorithmAES` + `kCCOptionPKCS7Padding`) voor
  AES-256-CBC, met CryptoKit voor HKDF en HMAC.
- Hergebruik het interop-ijkpunt: dezelfde known-answer-vector (sleutel `00..1f`,
  "geheim bericht") als Swift-test, zodat iOS byte-identiek is aan C#/Python.

### 9. Onafhankelijke audit
Eén ding dat niet zelf kan: een onafhankelijke cryptografische review. Kies bij
voorkeur een **EU/Nederlandse** auditor (bijv. Radically Open Security) — past
bij het soevereiniteit-verhaal. Te bekostigen via projectfinanciering voor
open source (bijv. NLnet / NGI Zero).
- [ ] Onafhankelijke crypto-audit uitgevoerd en opgevolgd

---

## Volgorde

- **Fase 1 — nu, goedkoop, hoogste waarde:** 1 (XEdDSA) + 2 (payload-cipher) +
  5 (backend-adapter) → 4 (live interop met Dino/Gajim). Bewijst dat het écht
  werkt met bestaande clients. Label blijft "experimenteel".
- **Fase 2 — hiervoor is de financiering:** 9 (onafhankelijke audit) + 3
  (test-vectoren).
- **Fase 3:** 6 (herstel-UX), 8 (native bridges), 7 (browser-WASM).
- **Pas ná Fase 2** en groen licht van `XmppOmemoProductionGuard` → publieke
  "audited E2EE"-claim. Tot dan: "ingebouwd, experimenteel".

## Bronnen

- XEP-0384: OMEMO Encryption, v0.9.1 — https://xmpp.org/extensions/xep-0384.html
- XEP-0420: Stanza Content Encryption (SCE)
- python-omemo (OMEMO 2 referentie) — https://github.com/Syndace/python-omemo
- Converse.js (browser-model) — https://conversejs.org/docs/html/features.html
- ejabberd OMEMO-interop knelpunt — https://github.com/processone/ejabberd/issues/4103
- Interne stukken: `docs/OMEMO_BACKEND_DECISION.md`,
  `docs/OMEMO_DOUBLE_RATCHET_AUDIT.md`, `docs/OMEMO_INTEROP_SMOKE.md`
