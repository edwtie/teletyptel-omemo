<?php
declare(strict_types=1);
namespace Tiedragon\Xmpp;

/** OMEMO 2 X3DH using libsodium's Ed25519 signing/conversions and X25519.
 * Local private identity encoding is libsodium's 64-byte Ed25519 secret key.
 * Test/helper code only: never provision end users' private keys on a server.
 */
final class XmppOmemoX3Dh
{
    public static function generateIdentityKeyPair(): array
    {
        $pair = sodium_crypto_sign_keypair();
        return ['publicKey' => base64_encode(sodium_crypto_sign_publickey($pair)),
            'privateKey' => base64_encode(sodium_crypto_sign_secretkey($pair)), 'algorithm' => 'Ed25519'];
    }

    public static function signPreKey(array $identity, string $preKey): string
    {
        return base64_encode(sodium_crypto_sign_detached(self::decode($preKey, 32), self::identitySecret($identity)));
    }

    public static function verifyBundle(array $bundle): void
    {
        $ik = self::decode($bundle['identityKey'], 32);
        $spk = self::decode($bundle['signedPreKeyPublic'], 32);
        $signature = self::decode($bundle['signedPreKeySignature'], 64);
        if (!sodium_crypto_sign_verify_detached($signature, $spk, $ik))
            throw new \RuntimeException('Invalid OMEMO signed pre-key signature.');
        sodium_crypto_sign_ed25519_pk_to_curve25519($ik); // Reject invalid identity points.
        if (empty($bundle['preKeys'])) throw new \RuntimeException('OMEMO 2 requires a one-time pre-key.');
        if ($bundle['signedPreKeyId'] < 1 || $bundle['signedPreKeyId'] > 0x7fffffff)
            throw new \RuntimeException('Invalid signed pre-key id.');
        $seen = [];
        foreach ($bundle['preKeys'] as $key) {
            if ($key['id'] < 1 || $key['id'] > 0x7fffffff || isset($seen[$key['id']]))
                throw new \RuntimeException('Invalid/duplicate pre-key id.');
            $seen[$key['id']] = true; self::decode($key['publicKey'], 32);
        }
    }

    public static function initiate(array $identity, array $ephemeral, array $bundle, ?int $preKeyId = null): array
    {
        self::verifyBundle($bundle);
        $keys = $bundle['preKeys'];
        $selected = $preKeyId === null ? $keys[random_int(0, count($keys) - 1)] : null;
        if ($preKeyId !== null) foreach ($keys as $candidate) if ($candidate['id'] === $preKeyId) $selected = $candidate;
        if ($selected === null) throw new \RuntimeException('Unknown one-time pre-key.');
        $private = sodium_crypto_sign_ed25519_sk_to_curve25519(self::identitySecret($identity));
        $remote = sodium_crypto_sign_ed25519_pk_to_curve25519(self::decode($bundle['identityKey'], 32));
        $ek = self::decode($ephemeral['privateKey'], 32);
        $dh = sodium_crypto_scalarmult($private, self::decode($bundle['signedPreKeyPublic'], 32))
            . sodium_crypto_scalarmult($ek, $remote)
            . sodium_crypto_scalarmult($ek, self::decode($bundle['signedPreKeyPublic'], 32))
            . sodium_crypto_scalarmult($ek, self::decode($selected['publicKey'], 32));
        sodium_memzero($private);
        return ['sharedSecret' => self::derive($dh), 'associatedData' => self::decode($identity['publicKey'], 32)
            . self::decode($bundle['identityKey'], 32), 'preKeyId' => $selected['id']];
    }

    public static function respond(array $identity, array $signedPreKey, ?array $oneTimePreKey,
        string $remoteIdentity, string $remoteEphemeral): array
    {
        if ($oneTimePreKey === null) throw new \RuntimeException('OMEMO 2 requires a one-time pre-key.');
        $ik = sodium_crypto_sign_ed25519_sk_to_curve25519(self::identitySecret($identity));
        $remote = sodium_crypto_sign_ed25519_pk_to_curve25519(self::decode($remoteIdentity, 32));
        $ek = self::decode($remoteEphemeral, 32);
        $spk = self::decode($signedPreKey['privateKey'], 32);
        $dh = sodium_crypto_scalarmult($spk, $remote) . sodium_crypto_scalarmult($ik, $ek)
            . sodium_crypto_scalarmult($spk, $ek) . sodium_crypto_scalarmult(self::decode($oneTimePreKey['privateKey'], 32), $ek);
        sodium_memzero($ik);
        return ['sharedSecret' => self::derive($dh), 'associatedData' => self::decode($remoteIdentity, 32)
            . self::decode($identity['publicKey'], 32)];
    }

    private static function identitySecret(array $identity): string
    {
        if (($identity['algorithm'] ?? null) !== 'Ed25519') throw new \RuntimeException('Legacy/unmarked identity requires explicit migration.');
        $key = self::decode($identity['privateKey'], 64);
        $derived = sodium_crypto_sign_seed_keypair(substr($key, 0, 32));
        if (!hash_equals(sodium_crypto_sign_publickey($derived), self::decode($identity['publicKey'], 32))
            || !hash_equals(sodium_crypto_sign_secretkey($derived), $key))
            throw new \RuntimeException('Identity key pair mismatch.');
        return $key;
    }
    private static function derive(string $dh): string
    {
        return hash_hkdf('sha256', str_repeat("\xff", 32) . $dh, 32, 'OMEMO X3DH', str_repeat("\0", 32));
    }
    private static function decode(string $value, int $length): string
    {
        $bytes = base64_decode($value, true);
        if ($bytes === false || strlen($bytes) !== $length) throw new \InvalidArgumentException('Invalid OMEMO key length/encoding.');
        return $bytes;
    }
}
