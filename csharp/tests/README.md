# C#-tests (nog over te zetten)

De OMEMO-tests in het hoofdproject staan in één groot bestand
(`tests/Tiedragon.XmppMessenger.Tests/Program.cs`) dat de héle messenger test,
niet alleen OMEMO. Dat bestand hier één-op-één overnemen zou de rest van de
codebase meeslepen.

**Nog te doen:** knip alleen de OMEMO-testgevallen eruit naar een los project
(`Teletyptel.Omemo.Tests`) met een verwijzing naar `../src/Teletyptel.Omemo.csproj`:

- `XMPP OMEMO payload matches Python interop vector`
- `protobuf matches reference vectors`
- `ratchet message matches reference vector`
- de serialize/parse-tests met `kex="true"`

De bijbehorende known-answer-vectoren staan in `docs/OMEMO_NAAR_PRODUCTIE.md`.

Tot die tijd wordt de correctheid gedekt door:
- `php/tests/omemo-protobuf-smoke.php` (protobuf + message-AEAD + tamper)
- `tools/omemo-payload-interop.py` en `tools/omemo-twomemo-oracle.py`
