<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/Xmpp/XmppAutoload.php';

use Tiedragon\Xmpp\XmppOmemoProtobuf;
use Tiedragon\Xmpp\XmppOmemoDoubleRatchet;

function bytesFrom(int $start, int $count): string
{
    return implode('', array_map('chr', range($start, $start + $count - 1)));
}

function expect(string $expected, string $actual, string $label): void
{
    if ($expected !== $actual) {
        fwrite(STDERR, "FAIL: {$label}\n  verwacht: {$expected}\n  gekregen: {$actual}\n");
        exit(1);
    }
}

// 1. Protobuf-codec tegen de twomemo-referentievectoren.
$messageWire = XmppOmemoProtobuf::encodeMessage(5, 3, bytesFrom(0, 32), 'geheim bericht');
expect(
    'CAUQAxogAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8iDmdlaGVpbSBiZXJpY2h0',
    base64_encode($messageWire),
    'OMEMOMessage'
);

$authWire = XmppOmemoProtobuf::encodeAuthenticatedMessage(bytesFrom(0xA0, 16), $messageWire);
expect(
    'ChCgoaKjpKWmp6ipqqusra6vEjYIBRADGiAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyIOZ2VoZWltIGJlcmljaHQ=',
    base64_encode($authWire),
    'OMEMOAuthenticatedMessage'
);

$kexWire = XmppOmemoProtobuf::encodeKeyExchange(7, 9, bytesFrom(0x40, 32), bytesFrom(0x60, 32), $authWire);
expect(
    'CAcQCRogQEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8iIGBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5/KkoKEKChoqOkpaanqKmqq6ytrq8SNggFEAMaIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIg5nZWhlaW0gYmVyaWNodA==',
    base64_encode($kexWire),
    'OMEMOKeyExchange'
);

$decodedMessage = XmppOmemoProtobuf::decodeMessage($messageWire);
expect('5|3|geheim bericht', $decodedMessage['n'] . '|' . $decodedMessage['pn'] . '|' . (string)$decodedMessage['ciphertext'], 'decode OMEMOMessage');

// 2. Berichtlaag-AEAD tegen de twomemo/doubleratchet-KAT.
$messageKey = bytesFrom(0, 32);
$associatedData = bytesFrom(0x40, 64);
$ratchetPublicKey = bytesFrom(0x80, 32);
$wire = XmppOmemoDoubleRatchet::encryptMessageKeyAead($messageKey, 5, 3, $ratchetPublicKey, $associatedData, 'geheim bericht');
expect(
    'ChCehFfk6Chyem+Pdk6igZeMEjgIBRADGiCAgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2enyIQk4JnpP6xk6KwSdkKzBPtBw==',
    base64_encode($wire),
    'berichtlaag-AEAD KAT'
);

$plaintext = XmppOmemoDoubleRatchet::decryptMessageKeyAead($messageKey, $wire, $associatedData);
expect('geheim bericht', $plaintext, 'AEAD round-trip');

// Tampering moet falen.
$tampered = $wire;
$tampered[2] = chr(ord($tampered[2]) ^ 0xff);
$failed = false;
try {
    XmppOmemoDoubleRatchet::decryptMessageKeyAead($messageKey, $tampered, $associatedData);
} catch (\RuntimeException $e) {
    $failed = true;
}
if (!$failed) {
    fwrite(STDERR, "FAIL: geknoeide MAC werd niet afgewezen\n");
    exit(1);
}

echo "PHP OMEMO protobuf smoke OK\n";
