> Historical document: this predates the 2026-12-06 fixes. For the current candidate, test coverage and remaining release conditions, see [OMEMO2_AUDIT_CANDIDATE.md](OMEMO2_AUDIT_CANDIDATE.md).

# Audit — achtergrond en precedent

## Waarom een audit

OMEMO bouwt op bewezen bouwstenen (Signal's X3DH + Double Ratchet). Het *protocol*
is wiskundig geanalyseerd en geldt als solide. Maar een bewijs over het protocol
zegt niets over de **code**: subtiele implementatiefouten kunnen een goed ontworpen
schema volledig breken, vaak zonder zichtbaar teken
([NCC Group](https://nccgroup.com/media/1mam4fxn/_the-importance-of-a-cryptographic-review.pdf)).

Daarom hoort een onafhankelijke **implementatie-audit** bij elke eigen OMEMO-code —
ook bij deze. Wie een reeds ge-auditte bibliotheek (libsignal, twomemo) hergebruikt,
kan grotendeels meeliften; wie zelf implementeert, niet.

## Precedent: de OMEMO-audit van Conversations

De bekendste OMEMO-client, **Conversations**, liet zijn OMEMO-implementatie
onafhankelijk onderzoeken:

- **Rapport:** *OMEMO: Cryptographic Analysis Report*
- **Uitgevoerd door:** Radically Open Security (Amsterdam) — een Europese,
  non-profit auditorganisatie
- **Jaar:** 2016 (concept, gebaseerd op de toenmalige ProtoXEP-versie van OMEMO)
- **Uitkomst:** één bevinding, die door een Conversations-ontwikkelaar is opgelost
- **Publiek beschikbaar:** <https://conversations.im/omemo/audit.pdf>

Dit rapport is **niet** in deze repository opgenomen — het is eigendom van de
auteurs (Radically Open Security / Conversations). We verwijzen ernaar als
precedent en model.

## Betekenis voor TeleTypTel

- We volgen dezelfde route: een onafhankelijke EU-auditor, met **Radically Open
  Security** als eerste keuze — dezelfde partij die de OMEMO-audit voor
  Conversations deed.
- De audit-scope is bij ons kleiner en goedkoper dan een audit "vanaf nul", omdat:
  1. het protocol al bewezen is, en
  2. onze interop-tests en de oracle (`tools/omemo-twomemo-oracle.py`) zwart-op-wit
     aantonen dat onze wire-format en KDF's **byte-identiek** zijn aan de canonieke
     twomemo-referentie.
- Financiering van de audit kan via open-source-projectfinanciering
  (bijv. NLnet / NGI Zero).

Zie ook `OMEMO_NAAR_PRODUCTIE.md` (punt 9, onafhankelijke audit).
