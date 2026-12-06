<?php
declare(strict_types=1);
require_once dirname(__DIR__) . '/lib/Xmpp/XmppAutoload.php';
use Tiedragon\Xmpp\XmppOmemo;
use Tiedragon\Xmpp\XmppOmemoDoubleRatchet as Ratchet;
use Tiedragon\Xmpp\XmppOmemoProtobuf as Proto;
use Tiedragon\Xmpp\XmppOmemoX3Dh as X3Dh;

$checks = 0;
function check(bool $ok): void { global $checks; ++$checks; if (!$ok) throw new RuntimeException('Audit readiness assertion failed.'); }
function rejects(callable $action): void {
    try { $action(); } catch (RuntimeException|InvalidArgumentException|SodiumException $e) { check(true); return; }
    throw new RuntimeException('Expected malformed/untrusted input rejection.');
}
$alice = X3Dh::generateIdentityKeyPair(); $bob = X3Dh::generateIdentityKeyPair();
$spk = Ratchet::generateKeyPair(); $opk = Ratchet::generateKeyPair(); $ek = Ratchet::generateKeyPair();
$bundle = ['identityKey' => $bob['publicKey'], 'signedPreKeyPublic' => $spk['publicKey'], 'signedPreKeyId' => 3,
    'signedPreKeySignature' => X3Dh::signPreKey($bob, $spk['publicKey']), 'preKeys' => [['id' => 7, 'publicKey' => $opk['publicKey']]]];
$a = X3Dh::initiate($alice, $ek, $bundle);
$b = X3Dh::respond($bob, $spk, $opk, $alice['publicKey'], $ek['publicKey']);
check(hash_equals($a['sharedSecret'], $b['sharedSecret']));
check(strlen($a['associatedData']) === 64 && hash_equals($a['associatedData'], $b['associatedData']));
$signature = base64_decode($bundle['signedPreKeySignature']); $signature[0] = chr(ord($signature[0]) ^ 1);
rejects(fn () => X3Dh::initiate($alice, $ek, array_replace($bundle, ['signedPreKeySignature' => base64_encode($signature)])));
rejects(fn () => X3Dh::initiate($alice, $ek, array_replace($bundle, ['preKeys' => []])));
rejects(fn () => X3Dh::respond($bob, $spk, null, $alice['publicKey'], $ek['publicKey']));
rejects(fn () => X3Dh::signPreKey(array_replace($alice, ['algorithm' => null]), $spk['publicKey']));
$as = Ratchet::createInitiatorState($a['sharedSecret'], $spk['publicKey']);
$bs = Ratchet::createResponderState($b['sharedSecret'], $spk);
$encrypted = Ratchet::encrypt($as, str_repeat("\x11", 48), $a['associatedData']);
rejects(fn () => Ratchet::createKeyTransport(52, $encrypted['message'], true));
$transport = Ratchet::createKeyTransport(52, $encrypted['message'], true, 'bob@example.test',
    ['preKeyId' => 7, 'signedPreKeyId' => 3, 'identityKey' => base64_decode($alice['publicKey']), 'ephemeralKey' => base64_decode($ek['publicKey'])]);
check(base64_decode($transport['cipherText'])[0] !== '{');
$decoded = Ratchet::tryParseKeyTransport($transport); check($decoded !== null);
$decrypted = Ratchet::decrypt($bs, $decoded, $b['associatedData']);
check(hash_equals(str_repeat("\x11", 48), $decrypted['plaintext']));
$plain = Ratchet::createKeyTransport(52, $encrypted['message']);
check(Ratchet::tryParseKeyTransport($plain) !== null);
check(Ratchet::tryParseKeyTransport(array_replace($plain, ['cipherText' => base64_encode('{"version":1}')])) === null);
rejects(fn () => Proto::decodeAuthenticatedMessage("\x08\x01\x12\x00"));
rejects(fn () => Proto::decodeMessage("\x08\x00\x08\x01"));
$xml = XmppOmemo::bundleElement($bundle);
check(str_contains($xml, '<spk') && str_contains($xml, '<spks') && str_contains($xml, '<ik') && str_contains($xml, '<pk'));
$parsed = XmppOmemo::parseBundle($xml);
check($parsed !== null && $parsed['signedPreKeyId'] === 3 && $parsed['preKeys'][0]['id'] === 7);
$published = XmppOmemo::bundlePublish('fixture', 52, $bundle);
check(str_contains($published, 'pubsub#access_model') && str_contains($published, 'pubsub#max_items') && str_contains($published, '>max<'));
echo "PASS: {$checks} PHP audit readiness checks (libsodium X3DH, signatures, protobuf transport, negative cases and bundle XML)\n";
